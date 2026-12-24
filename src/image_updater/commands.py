# The nightly run, install and accept.

import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from . import ctx
from .images import build_candidate, build_versions, check, download, registry_auth, upstream_digest
from .metrics import write_metrics
from .ntfy import notify
from .scan import blocked_markers, findings, scan, trivy_refresh
from .util import Result, die, log, ok, run, warn

RETRY_DELAY_S = 60


def by_image(entries):
  """Entries grouped by the image they share, each group where its image first appears."""
  groups = {}
  for entry in entries:
    groups.setdefault(entry["image"], []).append(entry)
  return list(groups.values())


def attempt(group):
  """Runs one image's check and returns {container: outcome} for every container in GROUP,
  all broken if it failed. One image's failure doesn't end the run. An error raised before
  anything changed (a registry or build input lookup) is tried again twice, a minute apart,
  so a blip doesn't cost the night. One from the rollout isn't: :rollback has moved."""
  containers = [e["container"] for e in group]
  for try_ in range(3):
    retry = False
    try:
      results = check(group) or dict.fromkeys(
        containers, Result("broken", "ended without an outcome")
      )
    except Result as r:
      results, retry = dict.fromkeys(containers, r), r.outcome == "error"
    except Exception as e:
      results = dict.fromkeys(containers, Result("broken"))
      log(f"error: {e}", sys.stderr)
    for container, r in results.items():
      if r.message:
        log(f"{container}: {r.message}")
    if not retry or try_ == 2:
      return {container: r.outcome for container, r in results.items()}
    time.sleep(RETRY_DELAY_S)


def wait_for_boot():
  """Every run waits for boot, inside the script: a timer firing during boot would
  otherwise hold boot open while its unit waits on it."""
  status = run("systemctl", "is-system-running", "--wait", check=False, capture=True).stdout.strip()
  if status == "degraded":
    failed = run(
      "systemctl", "list-units", "--failed", "--plain", "--no-legend", check=False, capture=True
    ).stdout
    warn(
      f"system degraded, failed units: {' '.join(line.split()[0] for line in failed.splitlines() if line)}"
    )
  elif status != "running":
    die(f"system is {status}")
  if not ctx.cfg["boot_delay_s"]:
    return
  up = int(float(Path("/proc/uptime").read_text().split()[0]))
  if up < ctx.cfg["boot_delay_s"]:
    log(f"waiting {ctx.cfg['boot_delay_s'] - up}s after boot")
    time.sleep(ctx.cfg["boot_delay_s"] - up)


def finish(clean, count):
  """The end of a nightly run, whatever happened."""
  try:
    write_metrics(clean, count)
  except OSError as e:
    warn(f"writing metrics failed: {e}")
  sys.exit(0 if clean else 1)


def update_all():
  dry = ctx.mode == "dry-run"
  count = Counter(
    {k: 0 for k in ("checked", "updated", "blocked", "failed", "error", "broken", "deferred")}
  )
  installed = [
    e
    for e in ctx.cfg["images"]
    if (Path(ctx.cfg["quadlet_dir"]) / f"{e['container']}.container").is_file()
  ]
  if not dry:
    wait_for_boot()
    # Only an update clears a marker, so one for a container that left the config, or lost
    # its quadlet, would otherwise stay in image_updater_blocked_days.
    names = {e["container"] for e in installed}
    for marker in blocked_markers():
      if marker.stem not in names:
        marker.unlink()
  ctx.auth = registry_auth()
  if not trivy_refresh():
    if dry:
      die("Trivy DB refresh failed")
    warn("Trivy DB refresh failed; nothing checked")
    notify(5, "Image updater broken", "Trivy DB refresh failed, so nothing was checked.")
    finish(False, count)
  started, broken = time.monotonic(), []
  for group in by_image(installed):
    if not dry and ctx.cfg["deadline_s"] and time.monotonic() - started > ctx.cfg["deadline_s"]:
      for entry in group:
        log(f"{entry['container']}: past the deadline, left for tomorrow")
      count["deferred"] += len(group)
      continue
    count["checked"] += len(group)
    for container, outcome in attempt(group).items():
      if outcome in ("updated", "blocked", "failed"):
        count[outcome] += 1
      # An error that outlasted its retries is broken too: expired registry credentials
      # would otherwise stop every update without an age alert ever firing.
      elif outcome in ("error", "broken"):
        count[outcome] += 1
        broken.append(container)
        warn(f"{container}: pipeline {outcome}")
  if dry:
    if broken:
      die(f"broken: {' '.join(broken)}")
    return
  if not ok("podman", "image", "prune", "-f"):
    warn("image prune failed")
  if broken:
    notify(
      5, "Image updater broken", f"Failed on: {' '.join(broken)}. See journalctl -u image_updater."
    )
    finish(False, count)
  finish(True, count)


def install_images(service):
  """Every image of SERVICE is loaded and passed the scan gate before its quadlets are
  copied, or the install stops here."""
  groups = by_image(e for e in ctx.cfg["images"] if e["service"] == service)
  if groups:
    ctx.auth = registry_auth()
    if not trivy_refresh():
      die("Trivy DB refresh failed")
  for group in groups:
    for container, outcome in attempt(group).items():
      if outcome == "blocked":
        die(f"{container}: blocked by the scan gate")
      if outcome not in ("unchanged", "loaded"):
        die(f"{container}: {outcome}")


def accept(containers):
  """Passes each container's current upstream digest, or build inputs, through the scan
  gate. An image that several of them share is scanned once. Each image is recorded as its
  scan ends, so a failure leaves the ones before it accepted."""
  entries = {e["container"]: e for e in ctx.cfg["images"]}
  unknown = [c for c in containers if c not in entries]
  if unknown:
    die(f"no image for container {' '.join(unknown)} on {ctx.host}")
  ctx.auth = registry_auth()
  if not trivy_refresh():
    die("Trivy DB refresh failed")
  for group in by_image(entries[c] for c in dict.fromkeys(containers)):
    accept_image(group)


def accept_image(group):
  """Scans the image GROUP's containers share and records it for each of them."""
  entry = group[0]
  container = entry["container"]
  report = ctx.tmp / f"{container}.json"
  if "upstream" in entry:
    key = upstream_digest(entry["upstream"])
    source = ctx.staging / container
    download(entry["upstream"], key, source)
  else:
    # The next run builds again, so what this passes is the inputs, not this image.
    try:
      key = build_versions(entry)
    except subprocess.CalledProcessError:
      die(f"can't resolve {entry['build']}'s build inputs")
    source = ctx.staging / f"{container}.tar"
    log(f"{container}: building {key}")
    build_candidate(entry, source)
  rc = scan(entry, source, report)
  if rc == 0:
    log(f"{container}: {key} has no fixable HIGH/CRITICAL findings")
  elif rc == 3:
    findings(report)
  else:
    die(f"trivy failed (exit {rc})")
  names = [e["container"] for e in group]
  for name in names:
    with (ctx.accepted / name).open("a") as f:
      f.write(f"{key}\n")
    log(f"{name}: accepted {key}; the next run loads it")
  notify(3, f"{', '.join(names)} accepted", f"{key} was accepted past the scan gate.")

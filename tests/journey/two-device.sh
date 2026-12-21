#!/usr/bin/env bash
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work="${JOURNEY_WORK:-$HOME/build/ragewarden/two-device}"
port="${JOURNEY_PORT:-18223}"
server="http://127.0.0.1:$port"
email="two-device-$(od -An -N4 -tx4 /dev/urandom | tr -d ' \n')@ragewarden.test"
password="two-device-correct-horse-battery-staple-$$"
app_id="ragewarden.ragedroid.fdroid"

say() { printf '[journey] %s\n' "$*"; }
die() { printf '[journey] FATAL: %s\n' "$*" >&2; exit 1; }

rm -rf "$work"; mkdir -p "$work"
cleanup() {
  code=$?
  for p in ${vw_pid:-} ${logcat_pid:-} ${events_pid:-} ${phone_pid:-} ${browser_pid:-}; do kill "$p" 2>/dev/null || true; done
  adb reverse --remove "tcp:$port" 2>/dev/null || true
  exit $code
}
trap cleanup EXIT INT TERM

vw="${RAGEWARDEN_VAULTWARDEN_BIN:-$(command -v vaultwarden || true)}"
[ -n "$vw" ] || die "no vaultwarden; enter nix develop <nixos-config>#ragewarden"
adb get-state >/dev/null 2>&1 || die "no device. Start one: ragedroid-emulator & ragedroid-wait-boot"

DATA_FOLDER="$work/vw" ROCKET_ADDRESS=127.0.0.1 ROCKET_PORT="$port" \
  DOMAIN="$server" SIGNUPS_ALLOWED=true WEB_VAULT_ENABLED=false LOG_LEVEL=warn \
  LOGIN_RATELIMIT_MAX_BURST=1000 LOGIN_RATELIMIT_SECONDS=1 \
  "$vw" >"$work/vaultwarden.log" 2>&1 &
vw_pid=$!
# Vaultwarden has no readiness notification: curl retries refused connections
# with its own backoff until it answers.
curl -fsS --retry 30 --retry-connrefused --retry-max-time 60 "$server/alive" >/dev/null ||
  die "vaultwarden never answered /alive; see $work/vaultwarden.log"
say "throwaway vaultwarden on $server; account $email"
adb reverse "tcp:$port" "tcp:$port" >/dev/null
adb uninstall "$app_id" >/dev/null 2>&1 || true
adb uninstall "$app_id.test" >/dev/null 2>&1 || true

events_dir=/data/local/tmp/rwd-events
adb shell "rm -rf $events_dir && mkdir -p $events_dir"
: >"$work/phone-events.log"
adb logcat -c
adb logcat -v raw -s RagewardenJourney:I | grep --line-buffered -v '^---' | sed -u 's/^/[phone] /' &
logcat_pid=$!
adb logcat -v raw -s RagewardenEvent:I | grep --line-buffered -v '^---' >>"$work/phone-events.log" &
events_pid=$!
to_phone() {
  adb shell "touch $events_dir/$1" </dev/null &&
    adb shell am broadcast -a ragewarden.journey.EVENT --es name "$1" -p "$app_id" >/dev/null </dev/null
}

(
  cd "$root/ragedroid" && gradle --no-daemon connectedFdroidDebugAndroidTest \
    -Pandroid.testInstrumentationRunnerArguments.class=ragewarden.ragedroid.journey.TwoDeviceTest \
    -Pandroid.testInstrumentationRunnerArguments.journeyServer="$server" \
    -Pandroid.testInstrumentationRunnerArguments.journeyEmail="$email" \
    -Pandroid.testInstrumentationRunnerArguments.journeyPassword="$password"
) >"$work/phone.log" 2>&1 &
phone_pid=$!

(
  cd "$root/ragemanifest/tests/playwright" && VAULTWARDEN_URL="$server" \
    TWO_DEVICE_EMAIL="$email" TWO_DEVICE_PASSWORD="$password" TWO_DEVICE_PHONE_EVENTS="$work/phone-events.log" \
    pnpm exec playwright test tests/two-device.spec.ts --reporter=list
) 2>&1 | tee "$work/browser.log" | while IFS= read -r line; do
  case "$line" in
  '[event] '*) to_phone "${line#\[event\] }" || die "could not send '$line' to the phone" ;;
  '[browser]'* | *✓* | *✘* | *passed* | *failed* | *skipped*) printf '%s\n' "$line" ;;
  esac
done &
browser_pid=$!

phone_ok=0; browser_ok=0
wait "$phone_pid" && phone_ok=1
say "phone half: $([ $phone_ok = 1 ] && echo passed || echo "FAILED, see $work/phone.log")"
wait "$browser_pid"
grep -q '1 passed' "$work/browser.log" && browser_ok=1
say "browser half: $([ $browser_ok = 1 ] && echo passed || echo "FAILED, see $work/browser.log")"
[ $phone_ok = 1 ] && [ $browser_ok = 1 ] || die "the two-device journey failed"
say "both halves passed"

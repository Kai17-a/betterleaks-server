#!/bin/sh
# Runs the k6 scenarios against the servers of perf/compose.yaml and prints
# each summary and the servers' peak memory. Results go to perf/results/.
#
#   ./perf/run.sh                    # S1-S5 against both targets
#   ./perf/run.sh s1 s4              # only these scenarios
#   TARGETS=nopii ./perf/run.sh s2   # only one target
#
# Extra k6 settings go through the environment as K6_ENV, e.g.
# K6_ENV="-e DURATION=10s".
#
# Every scenario runs even if one fails. The exit status is 1 when any k6 run
# failed: a threshold was crossed, or k6 did not run to the end. In the latter
# case no result of that scenario is left in perf/results/.
set -eu
cd "$(dirname "$0")/.."

: "${TARGETS:=nopii pii}"
: "${K6_ENV:=}"
[ $# -gt 0 ] || set -- s1 s2 s3 s4 s5

if [ "${SKIP_BUILD:-}" = "" ]; then
  docker build -q -t betterleaks-server:local . >/dev/null
  docker build -q -t betterleaks-pii:local presidio >/dev/null
fi

compose="docker compose -f perf/compose.yaml"
mkdir -p perf/results
# The k6 image runs as an unprivileged user.
chmod 0777 perf/results
trap '$compose down >/dev/null 2>&1' EXIT
$compose up -d --wait --no-build

service_of() { [ "$1" = pii ] && echo server || echo server-no-pii; }

# peak prints the highest memory use of a container since it started, read
# from its cgroup (cgroup v2 with the systemd driver).
peak() {
  id=$($compose ps -q "$1")
  f=/sys/fs/cgroup/system.slice/docker-$id.scope/memory.peak
  if [ -r "$f" ]; then
    echo "$1 peak memory: $(( $(cat "$f") / 1024 / 1024 )) MiB"
  else
    echo "$1 peak memory: unknown ($f not readable)"
  fi
}

{
  echo "commit: $(git rev-parse --short HEAD)$([ -z "$(git status --porcelain)" ] || echo ' (modified)')"
  echo "date: $(date -Iseconds)"
  echo "host: $(nproc) CPUs, $(free -g | awk '/^Mem:/ {print $2}') GiB, $(uname -r)"
  echo "limits: server cpus=${PERF_SERVER_CPUS:-4} mem=${PERF_SERVER_MEM:-2g}, pii mem=${PERF_PII_MEM:-3g}, k6 cpus=${PERF_K6_CPUS:-2}"
} | tee perf/results/environment.txt

failures=""
for s in "$@"; do
  script=$(cd perf && ls "$s"-*.js)
  for target in $TARGETS; do
    name="${script%.js}-$target"
    svc=$(service_of "$target")
    # Results of an earlier run must not pass for this one's.
    rm -f "perf/results/$name.json" "perf/results/$name.txt"
    # A fresh server process, so its peak memory belongs to this scenario.
    $compose restart "$svc" >/dev/null 2>&1
    $compose up -d --wait --no-build "$svc" >/dev/null 2>&1
    status=0
    # shellcheck disable=SC2086
    $compose run --rm -q k6 run --quiet -e TARGET="$target" $K6_ENV "/scripts/$script" || status=$?
    case $status in
      0) ;;
      # k6 ran to the end and saved its summary, but a threshold failed.
      99) failures="$failures $name(thresholds)" ;;
      # k6 did not run or stopped early: whatever it saved is not a result.
      *)
        rm -f "perf/results/$name.json"
        failures="$failures $name(k6-exit-$status)"
        echo "$name: k6 failed with exit status $status; no result saved" >&2
        continue
        ;;
    esac
    peak "$svc" | tee "perf/results/$name.txt"
    if [ "$target" = pii ]; then peak pii | tee -a "perf/results/$name.txt"; fi
  done
done

if [ -n "$failures" ]; then
  echo "failed:$failures" >&2
  exit 1
fi

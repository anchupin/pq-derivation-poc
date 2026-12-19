#!/usr/bin/env bash
# Runs the criterion benchmark on an Android phone over adb, pinned to one core.
#
# Builds `benches/restore.rs` for aarch64-linux-android with the NDK's clang, pushes it to
# /data/local/tmp/pqbench, runs the benchmarks in chunks under `taskset`, lets the phone cool
# down between chunks, and pulls criterion's output back. No root needed, and nothing is left on
# the phone afterwards.
#
#   ANDROID_NDK_HOME=~/Library/Android/sdk/ndk/29.0.13599879 \
#     scripts/android-bench.sh <cpu> <log dir> [criterion filter...]
#
# <cpu> is the core to pin to (taskset mask 1 << cpu). Each filter is a criterion regex run as
# one chunk; without filters, the two step groups are a chunk each and every restore and
# scaling benchmark is a chunk of its own. A phone on charge throttles its fastest core after
# one or two minutes of load, so the script pauses COOL_MIN seconds between chunks, and longer
# (up to COOL_MAX) until the core's cluster and the skin are back near their starting
# temperatures. It logs, per chunk, how long the core spent below its top frequency (from
# cpufreq's time_in_state), and reruns a chunk that spent more than a second there if RETRIES
# allows.
#
# criterion's output is merged into target/criterion-android/cpu<cpu>, so rerunning one chunk
# replaces only its results. The console output and a thermal/frequency log are appended to
# <log dir>/console.log and <log dir>/thermal.log. Then:
#
#   cargo run --release -p bench --bin report -- target/criterion-android/cpu<cpu> <out dir>
#
# Environment: ADB (default `adb`), ANDROID_API (default 30), COOL_MIN (seconds, default 20),
# COOL_MAX (seconds, default 20: a fixed pause), COOL_DELTA (°C above the starting temperature,
# default 1), RETRIES (reruns of a throttled chunk, default 0).

set -euo pipefail

cpu=${1:?usage: android-bench.sh <cpu> <log dir> [filter...]}
logs=${2:?usage: android-bench.sh <cpu> <log dir> [filter...]}
shift 2
filters=("$@")
if [ ${#filters[@]} -eq 0 ]; then
    filters=('^step/' '^step_slow/')
    for layout in A_default B_per_type; do
        for n in 1 3 5; do filters+=("^restore/$layout/$n\$"); done
        for n in $(seq 1 10); do filters+=("^scaling/$layout/$n\$"); done
    done
fi

adb=${ADB:-adb}
api=${ANDROID_API:-30}
cool_min=${COOL_MIN:-20}
cool_max=${COOL_MAX:-20}
cool_delta=${COOL_DELTA:-1}
retries=${RETRIES:-0}
device_dir=/data/local/tmp/pqbench
mask=$(printf '%x' $((1 << cpu)))
cpufreq=/sys/devices/system/cpu/cpu$cpu/cpufreq
workspace=$(cd "$(dirname "$0")/.." && pwd)
results=$workspace/target/criterion-android/cpu$cpu

mkdir -p "$logs" "$results"
console=$logs/console.log
thermal=$logs/thermal.log

# The cluster sensor of the pinned core, from the thermal HAL (sysfs thermal zones need root).
cluster=$("$adb" shell "cat $cpufreq/related_cpus" | tr -d '\r')
max_freq=$("$adb" shell "cat $cpufreq/cpuinfo_max_freq" | tr -d '\r')
min_freq=$("$adb" shell "cat $cpufreq/cpuinfo_min_freq" | tr -d '\r')
if [ "$(echo "$cluster" | wc -w | tr -d ' ')" -eq 1 ]; then
    sensor=BIG
elif [ "$max_freq" -gt 2000000 ]; then
    sensor=MID
else
    sensor=LITTLE
fi

# Build with the NDK clang as linker and as the C compiler of the Falcon sources.
host_tag=$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64
toolchain=${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/$host_tag/bin
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$toolchain/aarch64-linux-android$api-clang
export CC_aarch64_linux_android=$toolchain/aarch64-linux-android$api-clang
export AR_aarch64_linux_android=$toolchain/llvm-ar

build_log=$(cd "$workspace" && cargo bench --no-run --target aarch64-linux-android -p bench --bench restore 2>&1)
echo "$build_log" | sed "s#$workspace#.#g" >> "$console"
binary=$(echo "$build_log" | sed -n 's#.*Executable benches/restore.rs (\(.*\))#\1#p')

"$adb" shell "mkdir -p $device_dir"
"$adb" push "$workspace/$binary" "$device_dir/restore" > /dev/null
"$adb" shell "chmod 755 $device_dir/restore"

# "<epoch> <label> cur=<kHz> max=<kHz> BIG=.. MID=.. LITTLE=.. soc_therm=.. VIRTUAL-SKIN=.. battery=.. thermal-cpufreq-N=.."
snapshot() {
    local label=$1 freqs temps
    freqs=$("$adb" shell "cat $cpufreq/scaling_cur_freq $cpufreq/scaling_max_freq" | tr -d '\r' | tr '\n' ' ')
    temps=$("$adb" shell dumpsys thermalservice | tr -d '\r' | awk '
        /^Current temperatures from HAL:/ { section = 1; next }
        /^Current cooling devices from HAL:/ { section = 2; next }
        /^[A-Z]/ { section = 0 }
        section {
            match($0, /mValue=[-0-9.]+/); value = substr($0, RSTART + 7, RLENGTH - 7)
            match($0, /mName=[^,}]+/); name = substr($0, RSTART + 6, RLENGTH - 6)
            wanted = name ~ /^(BIG|MID|LITTLE|soc_therm|VIRTUAL-SKIN|battery)$/
            if (section == 1 && wanted) printf "%s=%.1f ", name, value
            if (section == 2 && name ~ /^thermal-cpufreq/) printf "%s=%s ", name, value
        }')
    set -- $freqs
    echo "$(date +%s) $label cur=$1 max=$2 $temps"
}

temp_of() {
    sed -n "s/.* $1=\([0-9.]*\) .*/\1/p" <<< "$2"
}

cool_enough() {
    awk -v c="$(temp_of "$sensor" "$1")" -v s="$(temp_of VIRTUAL-SKIN "$1")" \
        -v c0="$start_core" -v s0="$start_skin" -v d="$cool_delta" \
        'BEGIN { exit !(c <= c0 + d && s <= s0 + d) }'
}

# Waits at least COOL_MIN seconds, then until both the core's cluster sensor and the skin
# are within COOL_DELTA of where they were at the start.
cool_down() {
    local waited=0 now
    while true; do
        sleep 5
        waited=$((waited + 5))
        now=$(snapshot cooling)

        if [ $waited -ge "$cool_min" ] && cool_enough "$now"; then
            echo "$now (cooled for ${waited}s)" >> "$thermal"
            return
        fi

        if [ $waited -ge "$cool_max" ]; then
            echo "$now (paused ${waited}s, not back to the start temperatures)" >> "$thermal"
            return
        fi
    done
}

{
    echo
    echo "# $("$adb" shell getprop ro.product.model | tr -d '\r'), Android $("$adb" shell getprop ro.build.version.release | tr -d '\r') ($("$adb" shell getprop ro.build.id | tr -d '\r'))"
    echo "# cpu$cpu (cluster $cluster, max $max_freq kHz, sensor $sensor), taskset $mask; frequencies in kHz, temperatures in °C"
    echo "# during: the pinned core's scaling_cur_freq every 10 s while the chunk runs"
    echo "# residency: seconds the core's cluster spent at each frequency while the chunk ran"
} >> "$thermal"
start=$(snapshot start)
start_core=$(temp_of "$sensor" "$start")
start_skin=$(temp_of VIRTUAL-SKIN "$start")
echo "$start" >> "$thermal"

# Runs one chunk and sets `throttled` to the seconds the core spent between its lowest and its
# highest frequency: the lowest is idle, anything else in between is the thermal cap.
run_chunk() {
    local filter=$1 residency during bench

    echo "$(snapshot "before:$filter")" >> "$thermal"
    residency=$("$adb" shell "cat $cpufreq/stats/time_in_state" | tr -d '\r')
    "$adb" shell -n "cd $device_dir && CRITERION_HOME=$device_dir/criterion taskset $mask ./restore --bench --noplot '$filter'" 2>&1 \
        | tr -d '\r' | tee -a "$console" &
    bench=$!

    # The core's frequency while the chunk runs: a drop below max is throttling.
    during=""
    while kill -0 $bench 2> /dev/null; do
        sleep 10
        during="$during $("$adb" shell "cat $cpufreq/scaling_cur_freq" | tr -d '\r')"
    done
    wait $bench
    echo "$(date +%s) during:$filter$during" >> "$thermal"

    # Seconds the core spent at each frequency during the chunk (time_in_state is in 10 ms).
    residency=$( (echo "$residency"; echo; "$adb" shell "cat $cpufreq/stats/time_in_state" | tr -d '\r') | awk '
        NF == 0 { after = 1; next }
        !after { before[$1] = $2; next }
        $2 - before[$1] >= 10 { printf "%s=%.1fs ", $1, ($2 - before[$1]) / 100 }')
    throttled=$(echo "$residency" | tr ' ' '\n' | awk -F'[=s]' -v max="$max_freq" -v min="$min_freq" \
        '$1 > min && $1 < max { t += $2 } END { printf "%.1f", t }')
    echo "$(date +%s) residency:$filter $residency(below max: ${throttled}s)" >> "$thermal"
    echo "$(snapshot "after:$filter")" >> "$thermal"
}

# Merges what criterion wrote on the phone into $results.
pull_results() {
    local pulled
    pulled=$(mktemp -d)
    "$adb" pull "$device_dir/criterion" "$pulled" > /dev/null
    cp -R "$pulled/criterion/." "$results/"
    rm -r "$pulled"
}

# A chunk that spent more than a second below max is rerun after cooling, up to RETRIES times.
first=1
for filter in "${filters[@]}"; do
    for attempt in $(seq 0 "$retries"); do
        if [ $first -eq 0 ]; then
            cool_down
        fi
        first=0

        run_chunk "$filter"
        pull_results
        if awk -v t="$throttled" 'BEGIN { exit !(t <= 1) }'; then
            break
        fi

        echo "$(date +%s) throttled:$filter attempt $attempt" >> "$thermal"
    done
done

"$adb" shell "cd /data/local/tmp && rm -r pqbench"

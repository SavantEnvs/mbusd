#!/usr/bin/env bash
#
# mayhem/build.sh — build mbusd's oracle binary and its fuzz targets. Runs in /mayhem as `mayhem`.
#
#   build/mbusd                 upstream CMake build, NORMAL flags  -> mayhem/test.sh (the oracle)
#   mayhem/out/mbusd            the daemon, AFL + ASan/UBSan         -> target mbusd_config (-c @@)
#   mayhem/out/mbusd_session    upstream main() as mbusd_main() + mayhem/harness/mbusd_driver.c,
#                               AFL + ASan/UBSan                     -> target mbusd_session
#   mayhem/out/mbusd_rtu        the same driver in RTU-reply mode    -> target mbusd_rtu
#
# The fuzz targets are AFL file-input binaries: mbusd is a daemon whose conn_loop() never returns
# and keeps global state, so every input is its own process. AFL targets are their own reproducers
# (no -standalone). Re-runnable and offline: no network, no clean-checkout assumption.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# 1) Upstream's own CMake build with its normal flags: the oracle binary for mayhem/test.sh.
#    (build/ is in upstream's .gitignore, so `git clean -ffdX` removes the configured tree.)
env -u CFLAGS -u LDFLAGS cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_EXE_LINKER_FLAGS="$COVERAGE_FLAGS"
cmake --build build -j"$MAYHEM_JOBS" --target mbusd
test -x build/mbusd

# The feature defines CMake detected for this platform (TRXCTL, LOG, DEBUG, HAVE_CFMAKERAW, ...),
# so the fuzz build compiles exactly the code upstream's build does.
defs_line=$(sed -n 's/^C_DEFINES = //p' build/CMakeFiles/mbusd.dir/flags.make)
eval "DEFS=($defs_line)"

# 2) Fuzz builds: the project sources AND the driver with AFL instrumentation + sanitizers.
AFLCC=afl-clang-fast
FLAGS=($SANITIZER_FLAGS $DEBUG_FLAGS -O1 -pthread)
OUT=mayhem/out
mkdir -p "$OUT/obj"
export AFL_QUIET=1

$AFLCC "${FLAGS[@]}" -c mayhem/lsan_off.c -o "$OUT/obj/lsan_off.o"
lib_objs=()
for f in src/*.c; do
  b=$(basename "$f" .c)
  [ "$b" = main ] && continue
  $AFLCC "${FLAGS[@]}" "${DEFS[@]}" -c "$f" -o "$OUT/obj/$b.o"
  lib_objs+=("$OUT/obj/$b.o")
done
$AFLCC "${FLAGS[@]}" "${DEFS[@]}" -c src/main.c -o "$OUT/obj/main.o"
$AFLCC "${FLAGS[@]}" "${DEFS[@]}" -Dmain=mbusd_main -c src/main.c -o "$OUT/obj/main_lib.o"

# the daemon itself (config-file target)
$AFLCC "${FLAGS[@]}" "$OUT/obj/main.o" "${lib_objs[@]}" "$OUT/obj/lsan_off.o" -lutil -o "$OUT/mbusd"

# the two drivers
for mode in session rtu; do
  MODE=$(echo "$mode" | tr a-z A-Z)
  $AFLCC "${FLAGS[@]}" -DMBUSD_MODE_$MODE -c mayhem/harness/mbusd_driver.c -o "$OUT/obj/driver_$mode.o"
  $AFLCC "${FLAGS[@]}" "$OUT/obj/driver_$mode.o" "$OUT/obj/main_lib.o" "${lib_objs[@]}" \
      "$OUT/obj/lsan_off.o" -lutil -o "$OUT/mbusd_$mode"
done

ls -l build/mbusd "$OUT/mbusd" "$OUT/mbusd_session" "$OUT/mbusd_rtu"

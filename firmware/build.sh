#!/bin/sh
# Compiles every sketch for an Arduino Uno and puts the result where the page can load it.
# Needs arduino-cli, `arduino-cli core install arduino:avr@1.8.8` and
# `arduino-cli lib install Servo@1.3.0 LiquidCrystal@1.0.7`.
set -eu
cd "$(dirname "$0")"
out=../frontend/public/firmware
mkdir -p "$out"
for sketch in */*.ino; do
  name=${sketch%/*}
  build=$(mktemp -d)
  arduino-cli compile --fqbn arduino:avr:uno --warnings all --libraries libraries --output-dir "$build" "$name"
  cp "$build/$name.ino.hex" "$out/$name.hex"
done

// Reads one line at a time from the serial port and splits it into words.
#pragma once
#include <Arduino.h>

class BoardLine {
 public:
  char *command, *first, *second;

  // True when a whole line with at least two words has arrived.
  bool read() {
    while (Serial.available()) {
      char c = Serial.read();
      if (c == '\n') {
        bool whole = !overlong;
        text[used] = 0;
        used = 0;
        overlong = false;
        if (whole && split()) return true;
      } else if (c >= ' ') {
        if (used < sizeof text - 1) text[used++] = c;
        else overlong = true;  // The rest of the line is dropped, and so is the line.
      }
    }
    return false;
  }

  bool is(const char *name) const { return strcmp(command, name) == 0; }

  // Answers a request:  OK <seq> <what>
  void answer(const __FlashStringHelper *result, const __FlashStringHelper *what) const {
    Serial.print(result);
    Serial.print(' ');
    Serial.print(first);
    Serial.print(' ');
    Serial.println(what);
  }

 private:
  char text[64];
  byte used = 0;
  bool overlong = false;

  bool split() {
    command = strtok(text, " ");
    first = strtok(NULL, " ");
    second = strtok(NULL, " ");
    return command && first;
  }
};

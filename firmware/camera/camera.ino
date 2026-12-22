// SENTINEL AI real camera, for an Arduino Uno. Its light blinks when the camera answers.
//   ANSWER <seq>    answered by  OK <seq> ANSWERED
#include <BoardLine.h>

const byte LIGHT_PIN = 13;
const unsigned long BLINK_MS = 1500;
BoardLine line;
unsigned long since = 0;
bool blinking = false;

void setup() {
  Serial.begin(9600);
  pinMode(LIGHT_PIN, OUTPUT);
  Serial.println(F("READY"));
}

void loop() {
  if (line.read() && line.is("ANSWER")) {
    blinking = true;
    since = millis();
    line.answer(F("OK"), F("ANSWERED"));
  }
  if (!blinking) return;
  unsigned long passed = millis() - since;
  blinking = passed < BLINK_MS;
  digitalWrite(LIGHT_PIN, blinking && (passed / 150) % 2 == 0);
}

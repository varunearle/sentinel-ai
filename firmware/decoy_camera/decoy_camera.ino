// SENTINEL AI fake camera (decoy), for an Arduino Uno. Its light stays on for a
// while when the fake camera answers, so nobody confuses it with the real one.
//   ANSWER <seq>    answered by  OK <seq> ANSWERED
#include <BoardLine.h>

const byte LIGHT_PIN = 13;
const unsigned long LIT_MS = 4000;
BoardLine line;
unsigned long since = 0;
bool lit = false;

void setup() {
  Serial.begin(9600);
  pinMode(LIGHT_PIN, OUTPUT);
  Serial.println(F("READY"));
}

void loop() {
  if (line.read() && line.is("ANSWER")) {
    lit = true;
    since = millis();
    line.answer(F("OK"), F("ANSWERED"));
  }
  if (lit && millis() - since >= LIT_MS) lit = false;
  digitalWrite(LIGHT_PIN, lit);
}

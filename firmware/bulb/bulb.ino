// SENTINEL AI smart bulb, for an Arduino Uno. The bulb starts switched on.
//   COUNT <n>       times it was switched before the board was switched on
//   TOGGLE <seq>    answered by  OK <seq> ON  or  OK <seq> OFF
//   STATUS <seq>    answered the same way
#include <BoardLine.h>

const byte LAMP_PIN = 9;
BoardLine line;
bool on = true;

void setup() {
  Serial.begin(9600);
  pinMode(LAMP_PIN, OUTPUT);
  digitalWrite(LAMP_PIN, on);
  Serial.println(F("READY"));
}

void loop() {
  if (!line.read()) return;
  if (line.is("COUNT")) on = atoi(line.first) % 2 == 0;
  else if (line.is("TOGGLE")) on = !on;
  digitalWrite(LAMP_PIN, on);
  if (!line.is("COUNT")) line.answer(F("OK"), on ? F("ON") : F("OFF"));
}

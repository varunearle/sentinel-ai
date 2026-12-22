// SENTINEL AI gateway panel, for an Arduino Uno. It shows what the gateway does
// now. It is a display only: nothing connected here can change the gateway.
//   MODE <WATCH|DIVERT|BLOCK> <devices>
#include <BoardLine.h>
#include <LiquidCrystal.h>

const byte GREEN_PIN = 6, AMBER_PIN = 7, RED_PIN = 8;
LiquidCrystal lcd(12, 11, 5, 4, 3, 2);
BoardLine line;

void show(byte pin, const __FlashStringHelper *mode, const __FlashStringHelper *what, const char *devices) {
  digitalWrite(GREEN_PIN, pin == GREEN_PIN);
  digitalWrite(AMBER_PIN, pin == AMBER_PIN);
  digitalWrite(RED_PIN, pin == RED_PIN);
  lcd.clear();
  lcd.print(mode);
  lcd.setCursor(0, 1);
  lcd.print(what);
  lcd.print(devices);
}

void setup() {
  Serial.begin(9600);
  pinMode(GREEN_PIN, OUTPUT);
  pinMode(AMBER_PIN, OUTPUT);
  pinMode(RED_PIN, OUTPUT);
  lcd.begin(16, 2);
  Serial.println(F("READY"));
}

void loop() {
  if (!line.read() || !line.is("MODE") || !line.second) return;
  if (!strcmp(line.first, "BLOCK")) show(RED_PIN, F("BLOCK"), F("Devices: "), line.second);
  else if (!strcmp(line.first, "DIVERT")) show(AMBER_PIN, F("DIVERT"), F("Devices: "), line.second);
  else if (!strcmp(line.first, "WATCH")) show(GREEN_PIN, F("WATCH"), F("Nothing stopped"), "");
}

// SENTINEL AI smart lock, for an Arduino Uno (ATmega328P).
//
// One line each way at 9600 baud:
//   PAIR <key>            the only key that may open this lock
//   COUNT <n>             unlock requests that reached the lock before it was switched on
//   UNLOCK <seq> <key>    answered by  OK <seq> OPEN  or  NO <seq> LOCKED
//   STATUS <seq>          answered the same way, from the bolt's position
//
// The lock compares the key itself. Without PAIR it never opens.
#include <BoardLine.h>
#include <LiquidCrystal.h>
#include <Servo.h>

const byte SERVO_PIN = 9, GREEN_PIN = 7, RED_PIN = 8, BUZZER_PIN = 10;
const int CLOSED_ANGLE = 0, OPEN_ANGLE = 90;
const unsigned long OPEN_MS = 5000, FLASH_MS = 1200;

LiquidCrystal lcd(12, 11, 5, 4, 3, 2);
Servo bolt;
BoardLine line;
char paired[17] = "";
bool isOpen = false, refusing = false;
unsigned long openedAt = 0, refusedAt = 0;
unsigned int tries = 0;

void show(const __FlashStringHelper *text) {
  lcd.setCursor(0, 0);
  lcd.print(text);
  lcd.setCursor(0, 1);
  lcd.print(F("Requests: "));
  lcd.print(tries);
  lcd.print(F("     "));
}

void showBolt() { show(isOpen ? F("OPEN            ") : F("LOCKED          ")); }

void answer(bool open) { line.answer(open ? F("OK") : F("NO"), open ? F("OPEN") : F("LOCKED")); }

void open() {
  isOpen = true;
  openedAt = millis();
  refusing = false;
  digitalWrite(RED_PIN, LOW);
  digitalWrite(GREEN_PIN, HIGH);
  bolt.write(OPEN_ANGLE);
  tone(BUZZER_PIN, 1800, 120);
  showBolt();
}

void close() {
  isOpen = false;
  bolt.write(CLOSED_ANGLE);
  digitalWrite(GREEN_PIN, LOW);
  showBolt();
}

void refuse() {
  refusing = true;
  refusedAt = millis();
  tone(BUZZER_PIN, 300, 400);
  show(F("KEY REFUSED     "));
}

void handle() {
  if (line.is("PAIR")) {
    if (strlen(line.first) < sizeof paired) strcpy(paired, line.first);
  } else if (line.is("COUNT")) {
    tries = atoi(line.first);
    showBolt();
  } else if (line.is("UNLOCK")) {
    tries++;
    bool right = paired[0] && line.second && strcmp(line.second, paired) == 0;
    if (right) open();
    else refuse();
    answer(right);
  } else if (line.is("STATUS")) {
    answer(isOpen);
  }
}

void setup() {
  Serial.begin(9600);
  pinMode(GREEN_PIN, OUTPUT);
  pinMode(RED_PIN, OUTPUT);
  bolt.attach(SERVO_PIN);
  bolt.write(CLOSED_ANGLE);
  lcd.begin(16, 2);
  showBolt();
  Serial.println(F("READY"));
}

void loop() {
  if (line.read()) handle();
  if (isOpen && millis() - openedAt >= OPEN_MS) close();
  if (refusing) {
    unsigned long since = millis() - refusedAt;
    digitalWrite(RED_PIN, since < FLASH_MS && (since / 150) % 2 == 0);
    if (since >= FLASH_MS) {
      refusing = false;
      showBolt();
    }
  }
}

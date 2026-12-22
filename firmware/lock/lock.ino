// SENTINEL AI smart lock, for an Arduino Uno (ATmega328P).
//
// One line each way at 9600 baud:
//   PAIR <key>            the key that may open this lock
//   UNLOCK <seq> <key>    answered by  OK <seq> OPEN  or  NO <seq> LOCKED
//   STATUS <seq>          answered the same way, from the servo's position
//
// The lock compares the key itself. Without PAIR it never opens.
#include <LiquidCrystal.h>
#include <Servo.h>

const byte SERVO_PIN = 9, GREEN_PIN = 7, RED_PIN = 8, BUZZER_PIN = 10;
const int CLOSED_ANGLE = 0, OPEN_ANGLE = 90;
const unsigned long OPEN_MS = 5000, FLASH_MS = 1200;

LiquidCrystal lcd(12, 11, 5, 4, 3, 2);
Servo bolt;
char line[64], paired[17] = "";
byte used = 0;
bool overlong = false, isOpen = false;
unsigned long openedAt = 0, refusedAt = 0;
bool refusing = false;
unsigned int reached = 0;

void show(const __FlashStringHelper *text) {
  lcd.setCursor(0, 0);
  lcd.print(text);
  lcd.setCursor(0, 1);
  lcd.print(F("Requests: "));
  lcd.print(reached);
  lcd.print(F("     "));
}

void answer(const char *seq) {
  Serial.print(isOpen ? F("OK ") : F("NO "));
  Serial.print(seq);
  Serial.println(isOpen ? F(" OPEN") : F(" LOCKED"));
}

void close() {
  isOpen = false;
  bolt.write(CLOSED_ANGLE);
  digitalWrite(GREEN_PIN, LOW);
}

void unlock(const char *seq, const char *key) {
  reached++;
  if (paired[0] && strcmp(key, paired) == 0) {
    isOpen = true;
    openedAt = millis();
    refusing = false;
    digitalWrite(RED_PIN, LOW);
    digitalWrite(GREEN_PIN, HIGH);
    bolt.write(OPEN_ANGLE);
    tone(BUZZER_PIN, 1800, 120);
    show(F("OPEN            "));
    answer(seq);
    return;
  }
  refusing = true;
  refusedAt = millis();
  tone(BUZZER_PIN, 300, 400);
  show(isOpen ? F("OPEN, KEY WRONG ") : F("KEY REFUSED     "));
  Serial.print(F("NO "));
  Serial.print(seq);
  Serial.println(F(" LOCKED"));
}

void handle(char *text) {
  char *command = strtok(text, " "), *first = strtok(NULL, " "), *second = strtok(NULL, " ");
  if (!command || !first) return;
  if (strcmp(command, "PAIR") == 0 && !second && strlen(first) < sizeof paired) {
    strcpy(paired, first);
  } else if (strcmp(command, "UNLOCK") == 0) {
    unlock(first, second ? second : "");
  } else if (strcmp(command, "STATUS") == 0) {
    reached++;
    show(isOpen ? F("OPEN            ") : F("LOCKED          "));
    answer(first);
  }
}

void setup() {
  Serial.begin(9600);
  pinMode(GREEN_PIN, OUTPUT);
  pinMode(RED_PIN, OUTPUT);
  bolt.attach(SERVO_PIN);
  bolt.write(CLOSED_ANGLE);
  lcd.begin(16, 2);
  show(F("LOCKED          "));
  Serial.println(F("READY"));
}

void loop() {
  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n') {
      line[used] = 0;
      if (!overlong) handle(line);
      used = 0;
      overlong = false;
    } else if (c >= ' ') {
      if (used < sizeof line - 1) line[used++] = c;
      else overlong = true;
    }
  }
  if (isOpen && millis() - openedAt >= OPEN_MS) {
    close();
    show(F("LOCKED          "));
  }
  if (refusing) {
    unsigned long since = millis() - refusedAt;
    digitalWrite(RED_PIN, since < FLASH_MS && (since / 150) % 2 == 0);
    if (since >= FLASH_MS) {
      refusing = false;
      show(isOpen ? F("OPEN            ") : F("LOCKED          "));
    }
  }
}

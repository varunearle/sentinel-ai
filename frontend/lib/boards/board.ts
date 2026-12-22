import {
  AVRIOPort, AVRTimer, AVRUSART, CPU, PinState, avrInstruction,
  portBConfig, portCConfig, portDConfig, timer0Config, timer1Config, timer2Config, usart0Config,
} from "avr8js";
import { Lcd } from "./lcd";

export const CLOCK = 16_000_000;
const FLASH_BYTES = 0x8000;

/** What the parts on the board show right now. Read from the chip's pins, never from the page's wishes. */
export type Parts = { servo: number | null; lit: Record<string, boolean>; sound: boolean; lcd: [string, string] };

/** Intel HEX, as arduino-cli writes it. */
export function loadHex(text: string): Uint16Array {
  const bytes = new Uint8Array(FLASH_BYTES);
  for (const line of text.split("\n")) {
    if (line[0] !== ":" || line.slice(7, 9) !== "00") continue;
    const count = parseInt(line.slice(1, 3), 16);
    const address = parseInt(line.slice(3, 7), 16);
    for (let i = 0; i < count; i++) bytes[address + i] = parseInt(line.slice(9 + i * 2, 11 + i * 2), 16);
  }
  return new Uint16Array(bytes.buffer);
}

export type Wiring = {
  servo?: number;
  buzzer?: number;
  lcd?: { rs: number; e: number; d: readonly [number, number, number, number] };
  leds: Record<string, number>;
};

/** A board that is switched on says this first. Until then it cannot listen. */
const READY = "READY";
const LONGEST_LINE = 80;

/** One Arduino Uno: a simulated ATmega328P that runs compiled firmware, and the parts wired to its pins. */
export class Board {
  private readonly cpu: CPU;
  private readonly usart: AVRUSART;
  private readonly ports: [AVRIOPort, AVRIOPort];
  private readonly lcd = new Lcd();
  private readonly outbox: number[] = [];
  private levels: boolean[] = Array(14).fill(false);
  private pulseStart = 0;
  private angle: number | null = null;
  private soundAt = -CLOCK;
  private received = "";
  private ready = false;

  constructor(program: Uint16Array, private readonly wiring: Wiring, onLine: (line: string) => void) {
    this.cpu = new CPU(program.slice());
    for (const timer of [timer0Config, timer1Config, timer2Config]) new AVRTimer(this.cpu, timer);
    this.usart = new AVRUSART(this.cpu, usart0Config, CLOCK);
    this.ports = [new AVRIOPort(this.cpu, portDConfig), new AVRIOPort(this.cpu, portBConfig)];
    new AVRIOPort(this.cpu, portCConfig);
    for (const port of this.ports) port.addListener(() => this.pinsChanged());
    this.usart.onByteTransmit = (byte) => {
      if (byte === 10) {
        const line = this.received.trim();
        this.received = "";
        if (line === READY) this.ready = true;
        onLine(line);
      } else if (this.received.length < LONGEST_LINE) this.received += String.fromCharCode(byte);
    };
    this.usart.onRxComplete = () => this.sendNext();
  }

  /** Puts one line on the board's serial port. */
  send(line: string): void {
    for (const c of `${line}\n`) this.outbox.push(c.charCodeAt(0));
  }

  /** Lets the chip run for some simulated milliseconds. */
  run(ms: number): void {
    if (!this.usart.rxBusy) this.sendNext();
    const until = this.cpu.cycles + (ms * CLOCK) / 1000;
    while (this.cpu.cycles < until) {
      avrInstruction(this.cpu);
      this.cpu.tick();
    }
  }

  parts(): Parts {
    return {
      servo: this.angle,
      lit: Object.fromEntries(Object.entries(this.wiring.leds).map(([name, pin]) => [name, this.levels[pin]])),
      sound: this.cpu.cycles - this.soundAt < CLOCK / 20,
      lcd: this.lcd.lines(),
    };
  }

  private sendNext(): void {
    // writeByte refuses while the port is busy, so the byte stays for the next try.
    if (this.ready && this.outbox.length && this.usart.writeByte(this.outbox[0])) this.outbox.shift();
  }

  private pinsChanged(): void {
    const { servo, buzzer, lcd } = this.wiring;
    for (let pin = 0; pin < 14; pin++) {
      const port = this.ports[pin < 8 ? 0 : 1];
      const high = port.pinState(pin < 8 ? pin : pin - 8) === PinState.High;
      if (high === this.levels[pin]) continue;
      this.levels[pin] = high;
      if (pin === servo) this.servoPulse(high);
      if (pin === buzzer) this.soundAt = this.cpu.cycles;
      if (lcd && pin === lcd.e && !high) {
        this.lcd.write(this.levels[lcd.rs], lcd.d.reduce((n, p, bit) => n | (this.levels[p] ? 1 << bit : 0), 0));
      }
    }
  }

  /** A hobby servo reads its position from the length of the pulse: 544 to 2400 microseconds. */
  private servoPulse(high: boolean): void {
    if (high) this.pulseStart = this.cpu.cycles;
    else {
      const micros = ((this.cpu.cycles - this.pulseStart) / CLOCK) * 1e6;
      if (micros > 400 && micros < 2600) {
        this.angle = Math.round(Math.min(180, Math.max(0, ((micros - 544) / (2400 - 544)) * 180)));
      }
    }
  }
}

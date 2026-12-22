/** A 16x2 character display (HD44780) wired with four data lines, as far as the Arduino library uses it. */
export class Lcd {
  private readonly memory: string[] = Array(0x80).fill(" ");
  private address = 0;
  private fourLines = false;
  private high: number | null = null;

  /** One pulse on the enable pin. */
  write(isText: boolean, nibble: number): void {
    if (!this.fourLines) {
      // The display starts with eight data lines, until it is told to use four.
      if (!isText && nibble === 2) this.fourLines = true;
      return;
    }
    if (this.high === null) {
      this.high = nibble;
      return;
    }
    const byte = (this.high << 4) | nibble;
    this.high = null;
    if (isText) {
      this.memory[this.address] = String.fromCharCode(byte);
      this.address = (this.address + 1) & 0x7f;
    } else if (byte & 0x80) this.address = byte & 0x7f;
    else if (byte === 1) {
      this.memory.fill(" ");
      this.address = 0;
    } else if (byte >> 1 === 1) this.address = 0;
  }

  lines(): [string, string] {
    return [this.memory.slice(0, 16).join(""), this.memory.slice(0x40, 0x50).join("")];
  }
}

import type { Metadata } from "next";

export const metadata: Metadata = { title: "Terms | SENTINEL AI" };

export default function Terms() {
  return (
    <div className="prose">
      <h1>Terms</h1>
      <ul>
        <li>This is a demo of a simulated home. Nothing here connects to, scans or protects a real device.</li>
        <li>Device models, firmware versions and passwords are invented for the simulation.</li>
        <li>Results describe the simulation only. They are not a security audit of any product or home.</li>
        <li>Do not try to overload the service or reach another visitor&apos;s lab.</li>
        <li>The demo is provided as is. It may change, reset or go offline at any time.</li>
      </ul>
      <h2>Software by others</h2>
      <p>This site includes the work of these projects. Their licences apply to their parts.</p>
      <ul>
        <li>
          <a href="https://github.com/mrdoob/three.js">three.js</a>, copyright 2010-2026 three.js authors, MIT licence.
        </li>
        <li>
          <a href="https://github.com/wokwi/wokwi-elements">Wokwi Elements</a>, copyright 2020 Uri Shaked, MIT licence.
        </li>
        <li>
          <a href="https://github.com/wokwi/avr8js">avr8js</a>, copyright 2019-2025 Uri Shaked, MIT licence.
        </li>
        <li>
          <a href="https://github.com/lit/lit">Lit</a>, copyright 2017 Google LLC, BSD 3-Clause licence.
        </li>
        <li>
          The programs of the virtual boards contain the{" "}
          <a href="https://github.com/arduino/ArduinoCore-avr/tree/1.8.8">Arduino AVR core 1.8.8</a>,{" "}
          <a href="https://github.com/arduino-libraries/Servo/tree/1.3.0">Servo 1.3.0</a> and{" "}
          <a href="https://github.com/arduino-libraries/LiquidCrystal/tree/1.0.7">LiquidCrystal 1.0.7</a>, under the GNU
          Lesser General Public License 2.1 or later. The links lead to their source code.
        </li>
        <li>The 3D house was designed and modelled by our team member Anudeep GRS.</li>
      </ul>
    </div>
  );
}

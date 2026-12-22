"use client";

import { useRef } from "react";

const WORDS = [
  ["Fake camera (decoy, honeypot)", "A camera that exists only to be attacked. Nobody in the home needs it, so anyone who opens it is suspicious."],
  ["Fake key (honeytoken)", "A made-up password left in the fake camera's files. It opens nothing. Anyone who uses it must have been in the fake camera."],
  ["Risk score", "A warning level from 0 to 100. Each kind of suspicious behaviour adds fixed points. It is not the probability of an attack."],
  ["Diversion", "SENTINEL sends an attacker's requests for the real camera to the fake one, without telling the attacker."],
  ["Blocking", "The gateway stops every request from a device for 15 minutes. You can undo it."],
  ["Owner approval", "SENTINEL never blocks a device you own by itself. It asks you first."],
  ["Investigation", "A report on what happened, with links to the stored evidence. It says whether AI or fixed rules wrote it."],
  ["Gateway", "The one door every request has to pass. SENTINEL sits there and checks each one."],
];

export function WordGuide() {
  const dialog = useRef<HTMLDialogElement>(null);
  return (
    <>
      <button type="button" onClick={() => dialog.current?.showModal()}>
        What do these words mean?
      </button>
      <dialog ref={dialog} aria-labelledby="words-title" className="words">
        <h2 id="words-title">What the words mean</h2>
        <dl>
          {WORDS.map(([word, meaning]) => (
            <div key={word}>
              <dt>{word}</dt>
              <dd>{meaning}</dd>
            </div>
          ))}
        </dl>
        <button type="button" onClick={() => dialog.current?.close()}>
          Close
        </button>
      </dialog>
    </>
  );
}

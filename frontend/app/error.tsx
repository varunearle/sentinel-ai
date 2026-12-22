"use client";

/** Shown if a page breaks. The lab on the server is not affected. */
export default function PageError({ reset }: { reset: () => void }) {
  return (
    <div className="prose">
      <h1>This page stopped working</h1>
      <p>Your lab on the server is still there. Load the page again to go back to it.</p>
      <button type="button" className="primary" onClick={reset}>
        Load again
      </button>
    </div>
  );
}

import type { Metadata } from "next";

export const metadata: Metadata = { title: "Privacy | SENTINEL AI" };

export default function Privacy() {
  return (
    <div className="prose">
      <h1>Privacy</h1>
      <p>SENTINEL AI is a hackathon demo. It has no accounts, adverts or analytics, and sets no cookies.</p>
      <h2>What we keep</h2>
      <ul>
        <li>A random lab key in your browser&apos;s local storage, so a reload opens the same lab.</li>
        <li>Your choice of 2D map or 3D home, also in local storage.</li>
        <li>The simulated devices and events in your lab. None of it is about you or your own network.</li>
        <li>Your network address in server memory, used only to limit how many labs and requests one visitor makes.</li>
      </ul>
      <h2>AI</h2>
      <p>
        If an AI key is set on the server, the simulated events of an incident are sent to the AI provider the
        server uses, Anthropic or Google, which writes the investigation. They hold no data about you. Without a key, fixed rules write it and nothing is sent. Each
        investigation says which one wrote it.
      </p>
      <h2>How long</h2>
      <p>
        A lab ends after 30 minutes without use, or after 2 hours at most. Its records and address are then deleted. A
        server restart also deletes everything. Clearing site data removes the key from your browser. The AI
        provider keeps what it receives under its own policy, and Google may use it to improve its products.
      </p>
      <h2>Hosting</h2>
      <p>Vercel serves this page and Render runs the lab. They may keep their own access logs under their policies.</p>
    </div>
  );
}

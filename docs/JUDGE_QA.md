# 20 questions a judge may ask

**1. What problem do you solve?**
Smart-home devices are often weak, and the owner cannot see when somebody attacks one. SENTINEL AI finds the weak
devices, notices an attacker, and stops them, while the owner stays in charge.

**2. Why does smart-home security matter?**
These devices see and control private things: a camera shows your home, a lock opens your door. Many still have the
password they were sold with. If one device is taken over, it can be used to reach the others.

**3. What is a honeypot?**
A trap that looks like a real device. Ours is a fake camera. No one in the family has a reason to log in to it, so
anyone who does is suspicious. It holds nothing real.

**4. What is a honeytoken?**
Fake information that raises an alarm when somebody uses it. Our fake camera has a backup file with a fake lock key. The
key opens nothing. It is new each time, so when it is used, we know exactly when it was taken and by which device.

**5. How do you detect an attack?**
All traffic passes one gateway, and it records every request. Six rules look at those records: scanning, many wrong
passwords, touching the decoy, unusual traffic between devices, unusual traffic to the internet, and using a fake key.

**6. How is the risk score made?**
Each rule adds fixed points. Scanning adds 15 and touching the decoy adds 25, for example. Using a fake key sets the
score to at least 80. We chose these numbers ourselves. They have not been tested on real homes.

**7. How do you connect separate events into one story?**
Everything one device does goes into one incident with a timeline. If a second device uses a key that the first one
stole, both go into the same incident, because the key links them. Each line points to the recorded events.

**8. What does "diverted" mean?**
From a score of 50, the gateway sends the attacker's camera requests to the fake camera. The attacker asked for the real
camera, but the fake one answered. The real camera never got the request. We say this the same way on every screen.

**9. How does blocking work?**
From a score of 80, the gateway refuses every request from that device for 15 minutes. It decides this while it is
handling the request with the fake key, so the attacker's next request is already stopped.

**10. How do you know the block works?**
We test it. After each action, SENTINEL sends its own request through the same gateway. Only if that request is stopped
does the page say "confirmed". The guided demo ends with one more real attempt by the attacker, which is stopped too.

**11. What if you block the wrong device?**
The owner can press Undo. Then we test again that the device can get through. Blocks also end by themselves after 15
minutes. Everything is written in the audit log. Old evidence cannot cause the same block again. New evidence can.

**12. Why does the owner have to approve some blocks?**
Blocking your own phone or lock by mistake could hurt you. So for devices on the owner's list, SENTINEL only asks. It
never blocks them by itself, however high the score is. The owner can approve or reject.

**13. What does the AI do?**
It investigates. It reads the recorded events and writes a report: what happened, which devices were touched, what is
uncertain, and what it recommends. It cannot block, approve or undo anything. Fixed rules do that.

**14. What if the AI is down or there is no key?**
Fixed rules write the report instead, and the page says so. Detection and blocking never wait for the AI, so the home is
protected either way. The label on the report always says who wrote it.

**15. Can an attacker trick the AI with text, for example in a device name?**
They can try. That is called prompt injection. We mark all such text as untrusted, and the AI has no function that acts.
We also check its report against our records and throw it away if it cites events that do not exist or claims something
that did not happen. These checks catch many false statements, but no check catches all.

**16. Is this real data?**
No. The home, the devices and the attacks are simulated, and the page says so. Every line on the map is a request that
really went through our simulated gateway. We do not draw fake traffic.

**17. Can one visitor see or change another visitor's home?**
No. Each visitor gets a separate lab with its own secret key, addresses and records. In our load test 40 visitors used
the live site at once, and each tried to approve an action in someone else's lab. All 40 tries were refused.

**18. How did you measure the results?**
A script used the public site like a visitor: 30 attacks, 30 guest visits and 10 infected phones. It wrote down every
run, also slow ones. The time we show is only the server's own work, from getting the fake key to an active block. It is
not the time over the internet, and not the speed of a real router. The script and the data are on the Results page.

**19. What about false alarms?**
A guest who uses the bulb and types a password wrong twice gets a low score and is not blocked. In our benchmark no guest
visit raised an alert. But that is one scripted guest. We have not measured false alarms in real homes.

**20. What are the limits, and what comes next?**
It is a simulation, it knows one home, and a very slow attacker could stay under our limits. The next step would be a
small gateway computer between real devices and the router, one cheap camera, and a decoy beside it. Then we could
measure real traffic. We have not built that yet.

**21. Is there a hardware version?**
There is virtual hardware. Five simulated boards run real compiled Arduino firmware in the browser. When the owner opens
the door, the request goes through the gateway and the lock's motor turns. When the attacker uses the fake key, the lock
itself refuses it. After the block, the attacker's requests never reach the lock. We have not connected a physical board.
The same sketches compile for a real Arduino Uno.

**22. Can a hacked board fool SENTINEL?**
Not through this path. What a board says is only shown on the page, beside what the gateway recorded. It is never sent to
the server, so it cannot change a score, a block or an approval. We tested this with boards that always lie.

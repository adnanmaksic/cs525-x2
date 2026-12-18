**X2 - Anatomy of a Secure Connection**

**Predictions (written before running measure.sh)**

**P1. TLS 1.3 handshake vs. connect time to Japan**

I predict TLS 1.3 takes one round trip, the same as the TCP connect (SYN out, SYN-ACK back), because the ClientHello already carries a key share and the server answers with everything in one flight. So the handshake to Japan should be about 1.0x to 1.3x the connect time. Using my X1 minimum connect times to Japan:

Laptop: 157.3 ms connect, handshake about 160 to 205 ms.
Onyx: 199.2 ms connect, handshake about 200 to 260 ms.
Codespace: 107.2 ms connect, handshake about 110 to 140 ms.

The exception: if the server rejects my client's key share group, it sends a HelloRetryRequest and the handshake takes two round trips.

**P2. Autonomous systems from Onyx to Japan**

I predict about 5, somewhere between 4 and 6. Both ends are universities, so I think the path stays on research networks: Boise State, IRON (Idaho's regional network), Internet2, SINET (Japan's academic backbone), and maybe JAIST's own AS.

**P3. Which badssl.com hosts fail, and which checks**

expired.badssl.com: fails dates. The leaf expired in 2015, and I think the AddTrust cross-signed certificate in the chain expired in 2020 too.
wrong.host.badssl.com: fails name, since *.badssl.com only matches one label.
self-signed.badssl.com: fails root, since nothing in the trust store signed it.
untrusted-root.badssl.com: fails root, even though links passes.
revoked.badssl.com: passes all four, because tlscheck never checks revocation.

I think OpenSSL will agree with my checks every time.

**P4. Utah download vs. my laptop's link rate**

My laptop is on Wi-Fi (802.11ax, 5 GHz) with a transmit rate between 340 and 613 Mbps. I predict the Utah download will be about 40 to 60 Mbit/s, roughly 6 to 15 times slower. My T-Mobile connection is the bottleneck: a test download of the same file from deb.debian.org got 41 to 46 Mbit/s. Slow start on a 13 MB file and 802.11 overhead also keep it under the link rate.

**P5. Same certificate chain for www.boisestate.edu at all three vantage points**

I predict yes. The site is on Pantheon's CDN, which puts the same certificate on every server. Only where tlscheck's root check ends might differ, since that depends on each machine's own trust store.

**Task 5 - Analysis**

**1. Encapsulation**

**2. Counting round trips**

**3. Who owns your addresses**

**4. The AS path**

**5. Link state and distance vector by hand**

**6. Near is not fast**

**7. Which addresses change**

**8. Who checked your bytes**

**9. Your laptop's link**

**10. Is your link the bottleneck?**

**11. The handshake**

**12. The cipher suite**

**13. Who vouches for whom**

**14. Five ways to fail**

**15. What the network still sees**

**Task 6 - Catch the agent**

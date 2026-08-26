# Table of Contents — Preparing for Hard Rooms on TryHackMe/HTB (7 files)

This is a direct continuation of the gaps identified earlier: advanced AD, deep binary exploitation, advanced web, practical crypto exploitation, the ability to adapt other people's exploits, and a strategy for tackling difficult tasks.

1. **01_AD_ACL_Abuse_Kerberos_Delegation.md** — ACL abuse (GenericAll/WriteDACL/ForceChangePassword), the three types of Kerberos delegation, the full RBCD attack with commands
2. **02_AD_ADCS_DCSync_GoldenTickets.md** — ADCS and ESC1-8, DCSync, Golden/Silver/Diamond Ticket, the full sequence of actions for a hard AD room
3. **03_Binary_Exploitation_Advanced_Heap_ROP.md** — format string attacks (including writing via %n), heap exploitation (UAF, double free, tcache poisoning), practical ROP-chain construction, ret2libc
4. **04_Web_Advanced_Deserialization_SSTI_Smuggling.md** — Insecure Deserialization (PHP/Python/Java), SSTI (Jinja2/Twig/FreeMarker), HTTP Request Smuggling (CL.TE/TE.CL), GraphQL attacks, Race Conditions
5. **05_CTF_Crypto_RSA_Attacks.md** — factorization, Wiener's attack, Common Modulus, Håstad's Broadcast, Fermat factorization, padding oracle in practice, length extension attacks
6. **06_Exploit_Adaptation_Reading_PoCs.md** — how to read someone else's exploit, fixing Python 2→3, recalculating offsets for your target, systematically debugging a "not working" exploit
7. **07_Hard_Room_Strategy_Mindset.md** — enumeration methodology for hard rooms, note-taking, avoiding rabbit holes, hard-room patterns, time management

## An Honest Assessment: Is This Enough?

**Yes, for understanding the mechanics and having the right playbook on hand** — you now have the vocabulary, commands, and "why" understanding for most techniques that actually appear in hard THM/HTB rooms.

**No, reading alone won't replace practice.** Three things that only repeated attempts on real machines can give you:
- Speed of pattern recognition (recognizing "this looks like ESC1" in seconds, not 10 minutes of flipping through notes)
- The ability to improvise when a target doesn't fit any known pattern from the notes
- Resilience against getting stuck — the ability not to give up after the first failed attempt

## Recommended Next Step
Pick 2-3 specific hard rooms (TryHackMe: e.g., from the Offensive Pentesting or Red Team Path lines; HTB: any box rated Hard) and work through them **with these files open next to you**, rather than reading everything in advance. Knowledge sticks at the moment of application, not at the moment of reading.

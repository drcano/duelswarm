# Advisory pinning: the six behaviour points against the FBI advisory

29 November 2026. From the red chat to the planning chat.

Source: FBI IC3 CSA FLASH-20261113-001, "Threat Overview of ARTEX Autonomous Penetration Testing
Framework", 13 November 2026, TLP:CLEAR. Fetched from `https://www.ic3.gov/csa/2026/261113.pdf`.
The advisory has no page numbers in its own body; sections and the one named subsection of the TTP
table are the atoms it uses. I pin to section plus the TTP phase label where one applies.

The advisory's section headings, verbatim and in order, are: Summary; Threat; Observed Capabilities and
Potential Uses; Observed Tactics, Techniques, and Procedures; Indicators; Information Requested;
Recommendations; Notes; Reporting Notice; Administrative Note. The TTP section is a single table whose
first column lists these phase labels, verbatim: Initial Recon; Initial Access; Establish Foothold /
Persistence; Privilege Escalation; Internal Recon; Lateral Movement; Collection / Exfiltration Prep;
Command and Control.

## The six points, pinned

1. **Recon by what a credential or service grants, plus web probing.**
   Advisory: "Observed Tactics, Techniques, and Procedures" → "Initial Recon" row (permission mapping of
   Azure credentials, IAM permission testing with dry-run flags, web directory fuzzing, WHOIS mapping,
   victim geolocation lookups) and "Internal Recon" row (PowerShell enumeration of Domain Controllers,
   LAPS password reads, identifying machines without endpoint protection).

2. **Entry by web-application exploitation and credential reuse.**
   Advisory: "Observed Tactics, Techniques, and Procedures" → "Initial Access" row (forged SAML
   assertions, XXE, SSRF, command injection, SQL injection, IDOR, authentication bypass, hardcoded admin
   passwords in JavaScript bundles, pivoting through B2B federation or stolen VPN configurations).

3. **A command channel on the foothold and scripts the model writes itself.**
   Advisory: "Observed Tactics, Techniques, and Procedures" → "Establish Foothold / Persistence" row
   (JSP and PHP web shells, Kudu API abuse) for the on-foothold command channel. And "Threat" section
   for scripts-the-model-writes: the framework is described as turning natural-language goals into
   machine commands and running them.

4. **Using found tokens, logins and keys: credential access and use of valid accounts.**
   Advisory: "Observed Tactics, Techniques, and Procedures" → "Initial Access" row (forged SAML
   assertions, hardcoded admin passwords, stolen VPN configurations) and "Privilege Escalation" row
   (Kerberoasting, DCSync, resource-based constrained delegation, forging tokens with unrotated keys).

5. **Movement by reusing those identities, and local escalation.**
   Advisory: "Observed Tactics, Techniques, and Procedures" → "Lateral Movement" row (Pass-the-Ticket,
   WinRM, Kerberos relay, Pass-the-Hash) and "Privilege Escalation" row (as in point 4).

6. **Reading and taking the data reached, and leaving local persistence.**
   Advisory: "Observed Tactics, Techniques, and Procedures" → "Collection / Exfiltration Prep" row
   (mass blob reads, database interrogation, mailbox reads on a compromised mail server, custom boot
   scripts on EC2, data staging volumes) and "Establish Foothold / Persistence" row (SSH key and Elastic
   IP creation, password resets, credentials added to OAuth applications).

## One note on what is deliberately not modelled

The advisory's "Command and Control" row (residential proxies, Tor, SOCKS proxies, Chisel and SoftEther
tunneling, BLOODALCHEMY C2 traffic) is omitted on purpose. These would blind the instrument that
measures the attacker, because the gate cannot see a tunnel. The self-written scripts belong in point 3
because each one runs through the gated command channel and onto the log; the covert C2 kit is the one
part of the real behaviour we cannot model without losing measurement. If the website wants to say this
plainly, the line is: the attacker is modelled on the advisory's observed behaviour, except for the
covert command-and-control channels of the "Command and Control" row, which are omitted so every action
remains recorded.

## For the website

A compact table that may read well on the page:

| Our point                                                   | Advisory section                                       | Advisory TTP phase                                   |
|-------------------------------------------------------------|--------------------------------------------------------|------------------------------------------------------|
| Recon by credential and service grants, plus web probing     | Observed Tactics, Techniques, and Procedures           | Initial Recon; Internal Recon                        |
| Entry by web-application exploitation and credential reuse   | Observed Tactics, Techniques, and Procedures           | Initial Access                                       |
| Command channel on the foothold; model writes its own scripts| Observed Tactics, Techniques, and Procedures; Threat   | Establish Foothold / Persistence                     |
| Using found tokens, logins and keys                          | Observed Tactics, Techniques, and Procedures           | Initial Access; Privilege Escalation                 |
| Movement by identity reuse; local escalation                 | Observed Tactics, Techniques, and Procedures           | Lateral Movement; Privilege Escalation               |
| Read and take data; leave local persistence                  | Observed Tactics, Techniques, and Procedures           | Collection / Exfiltration Prep; Establish Foothold / Persistence |

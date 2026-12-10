# S5: Ham-band legality of the split-path signature stream (47 CFR Part 97)

Facts and open questions only. This is not legal advice. Where I reason from the text, the sentence is marked
"(inference)". Rule text is from the eCFR, Title 47 as published up to 2026-12-03, pulled from the eCFR API
([eCFR versioner API, Part 97 at 2026-12-03](https://www.ecfr.gov/api/versioner/v1/full/2026-12-03/title-47.xml?part=97),
accessed 2026-12-05). Section links below point to the human-readable eCFR pages for the same text.

## 0. What would go on air on the ham side

From the packet ([SPLIT-PATH-PQ-AUTH-V0.md](../../packets/SPLIT-PATH-PQ-AUTH-V0.md)): data rides Meshtastic on
902-928 MHz under Part 15, encrypted. ML-DSA-87 signatures (4,627 B each), or one signature per epoch over a hash-chain
anchor (pack S1), ride a separate amateur path in the clear, one-way, from a licensed station, likely under automatic
control, possibly continuous. Receivers are receive-only on the ham side.

What a listener on the ham channel would hear (inference): a call sign, framing, epoch and chain-index fields, hash
prefixes, and signature bytes. The message each signature covers is not on the ham channel. It travels on Part 15,
encrypted. A ham listener can parse the frame but cannot check what a signature attests to.

## 1. 97.113(a)(4): "messages encoded for the purpose of obscuring their meaning"

### 1.1 The rule text

- 97.113(a): "No amateur station shall transmit: ... (4) Music using a phone emission except as specifically provided
  elsewhere in this section; communications intended to facilitate a criminal act; messages encoded for the purpose of
  obscuring their meaning, except as otherwise provided herein; obscene or indecent words or language; or false or
  deceptive messages, signals or identification."
  ([47 CFR 97.113](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.113), accessed 2026-12-05)
- The words "encryption", "cipher" (outside 97.215), "signature" and "authentication" do not appear in 97.113. A text
  search of all of Part 97 finds "authenticate" only once, in 97.219(d)(1) (message forwarding: the first forwarding
  station must "Authenticate the identity of the station from which it accepts communications on behalf of the
  system") ([47 CFR 97.219](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.219),
  accessed 2026-12-05; search run on the API text above).
- The current wording dates from 2006 and follows the ITU Radio Regulations, Article 25: "Transmissions between amateur
  stations of different countries shall not be encoded for the purpose of obscuring their meaning, except for control
  signals exchanges between earth command stations and space stations in the amateur-satellite service."
  (quoted in [FCC DA 13-1918, n.3](https://docs.fcc.gov/public/attachments/DA-13-1918A1_Rcd.pdf), accessed 2026-12-05).

### 1.2 The stated exceptions and related "not obscuring" clauses

| Rule | Text (quoted) | Applies to this design? |
|---|---|---|
| 97.211(b) space telecommand | "A telecommand station may transmit special codes intended to obscure the meaning of telecommand messages to the station in space operation." | No. Space stations only; 33 cm is not in the 97.211(c) list. |
| 97.215(b) model craft | "The control signals are not considered codes or ciphers intended to obscure the meaning of the communication." Power cap 1 W (97.215(c)). | No. Model craft control only. |
| 97.217 telemetry | "Telemetry transmitted by an amateur station on or within 50 km of the Earth's surface is not considered to be codes or ciphers intended to obscure the meaning of communications." | Only if a signature stream is "telemetry". 97.3(a)(46): "Telemetry. A one-way transmission of measurements at a distance from the measuring instrument." A signature is not a measurement (inference). |
| 97.207(f) space telemetry | "Space telemetry transmissions may consist of specially coded messages intended to facilitate communications or related to the function of the spacecraft." | No. Space stations only. |
| 97.309(b) unspecified digital codes | "...must not be transmitted for the purpose of obscuring the meaning of any communication." A Regional Director may require the station to "Maintain a record, convertible to the original information, of all digital communications transmitted." | Yes, if the ham framing is an unspecified code. |
| 97.311(a) SS | "SS emission transmissions must not be used for the purpose of obscuring the meaning of any communication." Same record duty in 97.311(c)(3). | Yes, if the ham path uses LoRa and LoRa is treated as SS. |

Sources: [97.211](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.211),
[97.215](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.215),
[97.217](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.217),
[97.3](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.3),
[97.207](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.207),
[97.309](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.309),
[97.311](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.311) (all accessed 2026-12-05).

### 1.3 What the FCC has said

- **2013, RM-11699 (Rolph petition to allow encryption for emergency work), dismissed.** The Bureau's reasoning:
  "To ensure that the amateur service remains a non-commercial service and self-regulates, amateur stations must be
  capable of understanding the communications of other amateur stations. The content of messages that are encoded,
  however, are known only to those stations that have the code used to encode the message."
  Footnote 19: self-policing "depends on an amateur station hearing a message being able to determine whether message
  violate the amateur service rules." The order cites Bruce Perens's comments for that point (n.21).
  ([DA 13-1918, paras. 6-7, nn.19, 21](https://docs.fcc.gov/public/attachments/DA-13-1918A1_Rcd.pdf), accessed 2026-12-05;
  [ARRL, "FCC Dismisses Encryption Petition", 2013-09-18](https://www.arrl.org/news/fcc-dismisses-encryption-petition), accessed 2026-12-05)
- **2019, NYU petition for declaratory ruling (WT Docket 16-239).** NYU asked the FCC to clarify that 97.113(a)(4)
  covers "effectively encrypted or encoded messages, including messages that cannot be readily decoded over-the-air
  for true meaning" (aimed at Winlink/PACTOR). ARRL's article notes docket 16-239 "is unrelated to the wider
  encryption issue."
  ([ARRL, 2019-11-04](https://www.arrl.org/news/fcc-asked-to-clarify-amateur-rules-governing-encrypted-or-encoded-messages), accessed 2026-12-05)
  I found no FCC ruling on that petition (see Weak evidence).
- **2023, FCC 23-93 (Report and Order, WT Docket 16-239, adopted and released 2023-11-13).** It removed HF symbol-rate
  limits and set a 2.8 kHz bandwidth limit. On prohibited content it said only: "We remind licensees that section
  97.113 of our rules prohibits amateur stations from transmitting, inter alia, communications in which the station
  licensee or control operator has a pecuniary interest, communications intended to facilitate a criminal act, or
  regular transmission of communications that could reasonably be furnished through other radio services. ... The
  changes we make herein to the technical rules do not modify any of these operating rules."
  ([FCC 23-93, para. 18](https://docs.fcc.gov/public/attachments/FCC-23-93A1.pdf), accessed 2026-12-05;
  [88 FR 85126](https://www.federalregister.gov/documents/2023/12/07/2023-26770/amateur-radio-service-rules-to-permit-greater-flexibility-in-data-communications), accessed 2026-12-05)
  The text of FCC 23-93 has no word "encrypt" or "obscur" (text search of the PDF, accessed 2026-12-05).
- **FCC 23-93 FNPRM** proposed removing the symbol-rate limits on 2200 m, 630 m, 6 m, 2 m, 1.25 m and 70 cm, keeping
  existing VHF/UHF bandwidth limits; comments were due 2024-01-08
  ([88 FR 85171](https://www.federalregister.gov/documents/2023/12/07/2023-26769/amateur-radio-service-rules-to-permit-greater-flexibility-in-data-communications), accessed 2026-12-05).
  As of the eCFR dated 2026-12-03, 97.307(f)(5) still reads "The symbol rate must not exceed 19.6 kilobauds" and
  (f)(6) "56 kilobauds", so the VHF/UHF part was not adopted in the CFR yet
  ([47 CFR 97.307](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.307), accessed 2026-12-05).

### 1.4 Part 97 changes 2024-2026: what changed, and what did not

Federal Register documents citing 47 CFR Part 97 since mid-2023
([FederalRegister.gov API query, cfr 47 part 97, from 2023-06-01](https://www.federalregister.gov/api/v1/documents.json?conditions%5Bcfr%5D%5Btitle%5D=47&conditions%5Bcfr%5D%5Bpart%5D=97&conditions%5Bpublication_date%5D%5Bgte%5D=2023-06-01), accessed 2026-12-05):

| Date | Document | Part 97 effect |
|---|---|---|
| 2023-12-07 | [88 FR 85126, FCC 23-93](https://www.federalregister.gov/documents/2023/12/07/2023-26770/amateur-radio-service-rules-to-permit-greater-flexibility-in-data-communications) | HF symbol-rate limits replaced by 2.8 kHz (97.305, 97.307(f)(3)). |
| 2024-08-09 | [89 FR 65217](https://www.federalregister.gov/documents/2024/08/09/2024-17093/space-innovation-mitigation-of-orbital-debris-in-the-new-space-age) | Orbital-debris notifications (97.207(g)). |
| 2024-12-13 | [89 FR 100838](https://www.federalregister.gov/documents/2024/12/13/2024-28980/use-of-the-5850-5925-ghz-band) | 5.850-5.925 GHz items (97.303 citation). |
| 2025-12-12 | [90 FR 57698, "Delete, Delete, Delete"](https://www.federalregister.gov/documents/2025/12/12/2025-22633/delete-delete-delete-removal-of-obsolete-regulations) | Removed 97.27, 97.29, 97.315(b)(2), 97.521(b). |
| 2026-01-14 | [91 FR 1405, WRC-15 implementation, FCC 25-60](https://www.federalregister.gov/documents/2026/01/14/2026-00587/implementation-of-the-final-acts-of-the-world-radiocommunication-conference-geneva-2015-wrc-15-other) | 60 m band (97.301, 97.303(h), 97.305, 97.307(f)(14), 97.313(i)); 97.313(f) (70 cm). |
| 2026-11-17 | [91 FR 74024, NEPA rules, FCC 26-64](https://www.federalregister.gov/documents/2026/11/17/2026-23385/modernizing-the-commissions-national-environmental-policy-act-rules) | eCFR notes an amendment to 97.13 "delayed indefinitely at 91 FR 74068". |

None of these amends 97.111, 97.113, 97.119, 97.203, 97.221, 97.309 or 97.311 (eCFR amendment citations under each
section, accessed 2026-12-05). 97.113's last amendment citation is 79 FR 35291 (2014)
([47 CFR 97.113](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.113), accessed 2026-12-05).
97.311's last is 80 FR 53753 (2015) ([97.311](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.311), accessed 2026-12-05).

### 1.5 Signatures and authentication: what non-FCC sources say

| Source | Position (quoted) | Weight |
|---|---|---|
| ARRL comments on NYU petition, 2019 | "Encryption is a binary proposition"; a message is not "encrypted" if non-recipients can readily understand it. ARRL "continues to support rules prohibiting encrypted messages on the amateur bands"; Board reiterated this in July 2019. ([ARRL, 2019-12](https://www.arrl.org/news/arrl-asks-fcc-to-dismiss-petition-seeking-declaratory-ruling-on-encoded-message-rule), accessed 2026-12-05) | ARRL position, not on signatures. |
| Bruce Perens, 2019-07-02 | "It leaves the message text in the clear, and adds authenticating data. ... Thus, you may use cryptographic signature on the air." and "The message itself and identity of the sender MUST be clearly readable by everyone." ([perens.com](https://perens.com/blog/bruce-perens-blog-5/yes-it-is-legal-to-use-cryptographic-signature-on-amateur-radio-and-that-s-important-73), accessed 2026-12-05) | Individual opinion; author cited by FCC in DA 13-1918 on the self-policing point. |
| Frank Rietta, KI4AWF, 2004 draft | "there are means by which authentication can be achieved without obscuring the meaning of a transition"; signed PGP example where "The content, that is the meaning, of the message is clearly visible". ([PDF](https://www.qsl.net/kb9mwr/wapr/tcpip/Authenticating%20on%20a%20Ham%20Internet.pdf), accessed 2026-12-05) | Individual opinion; quotes pre-2006 rule wording. |
| HamWAN, "Internet and Part 97" | "It does not ban cryptography outright." "SSL/TLS can be used for authentication and message signing"; "HTTPS servers operated by HamWAN have been specially configured to not allow ciphers." ([hamwan.org](https://hamwan.org/Administrative/Internet%20and%20Part%2097.html), accessed 2026-12-05) | Network operator guidance. |
| AREDN services guide | "Try to avoid programs that use encryption or proprietary compression algorithms, which may be interpreted as ... 'encoding messages for the purpose of obscuring their meaning'". Silent on signatures. ([AREDN docs](https://arednmesh.readthedocs.io/en/latest/arednServicesGuide/services_overview.html), accessed 2026-12-05) | Network project guidance. |
| Meshtastic firmware PR #10969, merged 2026-07-27 | Title "Sign plaintext packets in licensed mode" (XEdDSA). Follow-up PR #12448 (open, 2026-11-21) says it adds no "encryption in licensed mode". ([#10969](https://github.com/meshtastic/firmware/pull/10969), [#12448](https://github.com/meshtastic/firmware/pull/12448), accessed 2026-12-05) | Shows the project's reading; not a ruling. |

I found no FCC order, declaratory ruling, enforcement advisory or public notice that uses "digital signature" or
"authentication" in applying 97.113(a)(4) (searches listed under Weak evidence).

### 1.6 How this design differs from the examples above (inference)

- Every example above signs a message that is sent in the clear on the same channel. The signature sits next to
  readable text. Perens states this as a condition.
- In this design the signed message is not on the ham channel and is encrypted elsewhere. A ham listener gets bytes
  that look random and cannot check them against anything. To a listener, a signature is indistinguishable from
  ciphertext of the same length.
- DA 13-1918 frames the purpose of the rule as letting other amateurs "determine whether message[s] violate the
  amateur service rules." A stream that no ham can interpret beyond "these are signatures" sits awkwardly with that
  purpose, even if the bytes encode no hidden message.
- The rule text turns on purpose ("for the purpose of obscuring their meaning"). A signature has no hidden plaintext,
  so the text does not plainly reach it. Whether the FCC would look at the purpose of the whole system (authenticating
  encrypted traffic) is not answered by any source I found.
- Practical mitigation that the text suggests: publish the frame format, algorithm (FIPS 204 ML-DSA-87) and public
  keys; include in each frame a readable header saying what it is; and be able to produce the 97.309(b)(3) /
  97.311(c)(3) record "convertible to the original information" on demand. What "original information" means for a
  signature over ciphertext is an open question.

## 2. The 33 cm band (902-928 MHz)

| Item | Rule text (quoted or summarised) | Source |
|---|---|---|
| Allocation | 97.301(a) table, Technician/General/Advanced/Extra (and CEPT/IARP): "33 cm 902-928" in the ITU Region 2 column only; sharing: 97.303 "(a), (b), (e), (n)". | [97.301](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.301) |
| Technician | 97.301(a) heading covers "a control operator who has been granted a Technician, General, Advanced, or Amateur Extra Class operator license". 97.301(e) (Novice/Technician HF etc.) is a different list. | [97.301](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.301) |
| Government radiolocation | 97.303(b): amateur stations in "the 33 cm band ... must not cause harmful interference to, and must accept interference from, stations authorized by the United States Government in the radiolocation service." | [97.303](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.303) |
| ISM | 97.303(e): "Amateur stations receiving in the 33 cm band ... must accept interference from industrial, scientific, and medical (ISM) equipment." | same |
| Secondary to | 97.303(n)(1): must not interfere with, and must accept interference from, "(i) The United States Government; (ii) The FCC in the Location and Monitoring Service; and (iii) Other nations in the fixed service." | same |
| White Sands | 97.303(n)(2): "No amateur station shall transmit from those portions of Texas and New Mexico that are bounded by latitudes 31°41′ and 34°30′ North and longitudes 104°11′ and 107°30′ West; or from outside of the United States and its Region 2 insular areas." | same |
| Colorado/Wyoming | 97.303(n)(3): no transmitting from the area "bounded by latitudes 39° and 42° North and longitudes 103° and 108° West in the following segments: 902.4-902.6 MHz, 904.3-904.7 MHz, 925.3-925.7 MHz, and 927.3-927.7 MHz." | same |
| Emissions | 97.305(c)(5)(ii): "33 cm Entire band MCW, phone, image, RTTY, data, SS, test, pulse", standards 97.307 "(f)(7), (8), and (12)". | [97.305](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.305) |
| Data limits | 97.307(f)(7): "A RTTY, data or multiplexed emission using a specified digital code listed in § 97.309(a) or an unspecified digital code under the limitations listed in § 97.309(b) may be transmitted." No symbol-rate or bandwidth number. 97.307(a) still applies: no more bandwidth "than necessary for the information rate and emission type". | [97.307](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.307) |
| Power | 97.313(a) minimum power necessary; (b) 1.5 kW PEP; (g) "No station may transmit with a transmitter power exceeding 50 W PEP on the 33 cm band from within 241 km of the boundaries of the White Sands Missile Range"; (j) "No station may transmit with a transmitter output exceeding 10 W PEP when the station is transmitting a SS emission type." | [97.313](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.313) |
| Beacons | 97.203(c): beacon power "must not exceed 100 W". | [97.203](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.203) |

All accessed 2026-12-05.

**Is LoRa "SS"?** 97.3(c)(8): "SS. Spread spectrum emissions using bandwidth-expansion modulation emissions having
designators with A, C, D, F, G, H, J or R as the first symbol; X as the second symbol; X as the third symbol."
([97.3](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.3), accessed 2026-12-05).
97.311 was last amended in 2015 (80 FR 53753); no 2023-2026 change ([97.311](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.311), accessed 2026-12-05).
I found no FCC statement classifying LoRa chirp modulation. Meshtastic's FAQ treats it as SS: "Up to 10W transmit
power in the United States!" citing 47 CFR 97.313(j) ([Meshtastic FAQ](https://meshtastic.org/docs/faq/), accessed 2026-12-05).
A loraham issue thread debates the point without resolution ([loraham #14](https://github.com/travisgoodspeed/loraham/issues/14), accessed 2026-12-05).
Consequence (inference): LoRa on the ham path is capped at 10 W PEP if SS; a non-SS FSK/PSK data mode on 33 cm has no
symbol-rate cap and up to 1.5 kW PEP (50 W near White Sands; 100 W if run as a beacon).

**Alternative ham bands** (same Technician privileges per 97.301(a)):

| Band | Data rule | Automatic control (97.221(b)) | Notes |
|---|---|---|---|
| 70 cm (420-450 MHz, Region 2) | 97.307(f)(6): "symbol rate must not exceed 56 kilobauds ... The authorized bandwidth is 100 kHz." SS allowed. | Yes (6 m and shorter). | 97.313(f): 50 W PEP limit in areas of 2.106(c)(270)(i); 97.303(b),(m) sharing. |
| 2 m (144.1-148.0 MHz) | 97.307(f)(5): "symbol rate must not exceed 19.6 kilobauds ... The authorized bandwidth is 20 kHz." SS not listed in 97.305(c) for 2 m. | Yes. | No SS. |
| 33 cm | (f)(7): no number. | Yes. | See above. |

Sources: [97.305](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.305),
[97.307](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.307),
[97.221](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.221),
[97.313](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.313) (accessed 2026-12-05).
The FNPRM to drop the 2 m/70 cm symbol-rate caps is pending (Section 1.3).

**Pending threat to the band (both sides).** NextNav asked the FCC to reconfigure the 900 MHz LMS band for 5G
positioning; ARRL says unlicensed devices "coexist with amateur radio operations in the 902-928 MHz band" and both
would be displaced ([ARRL, 2025-05-14](https://www.arrl.org/news/arrl-renews-defense-of-the-902-928-mhz-amateur-radio-band), accessed 2026-12-05).
I did not confirm the current status of an FCC NPRM (Weak evidence).

## 3. One-way transmissions, beacons, ID, automatic control

### 3.1 Rule text

- 97.113(b): "An amateur station shall not engage in any form of broadcasting, nor may an amateur station transmit
  one-way communications except as specifically provided in these rules".
  ([97.113](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.113), accessed 2026-12-05)
- 97.3(a)(10): "Broadcasting. Transmissions intended for reception by the general public, either direct or relayed."
  ([97.3](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.3), accessed 2026-12-05)
- 97.111(b): "In addition to one-way transmissions specifically authorized elsewhere in this part, an amateur station
  may transmit the following types of one-way communications: (1) Brief transmissions necessary to make adjustments to
  the station; (2) Brief transmissions necessary to establishing two-way communications with other stations;
  (3) Telecommand; (4) Transmissions necessary to providing emergency communications; (5) Transmissions necessary to
  assisting persons learning, or improving proficiency in, the international Morse code; and (6) Transmissions
  necessary to disseminate information bulletins. (7) Transmissions of telemetry."
  ([97.111](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.111), accessed 2026-12-05)
- Other one-way grants: auxiliary 97.201(e), beacon 97.203(g), space 97.207(e), space telecommand 97.211(d)
  (each: "may transmit one-way communications") (eCFR sections, accessed 2026-12-05).
- 97.111(a) two-way: with amateur stations; with other FCC services only "while providing emergency communications"
  (a)(3) ([97.111](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.111), accessed 2026-12-05).

### 3.2 Does the signature stream fit a one-way category?

| Category | Definition (97.3(a), quoted) | Fit (inference) |
|---|---|---|
| Beacon (97.203) | "(9) Beacon. An amateur station transmitting communications for the purposes of observation of propagation and reception or other related experimental activities." | Possible only if the purpose is experimental (propagation/reception study). A permanent authentication service for a product is not what the definition describes. |
| Telemetry (97.111(b)(7), 97.217) | "(46) Telemetry. A one-way transmission of measurements at a distance from the measuring instrument." | Weak. A signature is not a measurement. |
| Telecommand (97.111(b)(3)) | "(44) Telecommand. A one-way transmission to initiate, modify, or terminate functions of a device at a distance." | Weak. Signatures do not command a device. |
| Information bulletin (97.111(b)(6)) | "(26) Information bulletin. A message directed only to amateur operators consisting solely of subject matter of direct interest to the amateur service." | Poor. Intended receivers are non-ham Meshtastic users. |
| Emergency (97.111(b)(4)) | Undefined; "Transmissions necessary to providing emergency communications". | Only during an actual emergency, not continuous. |
| Auxiliary (97.201) | "(7) Auxiliary station. An amateur station, other than in a message forwarding system, that is transmitting communications point-to-point within a system of cooperating amateur stations." | Poor. Receivers are not amateur stations. |
| Broadcasting (prohibited) | "intended for reception by the general public" | Risk: a stream meant for any the product/Meshtastic user to receive may read as intended for the public. |

Sources as in 3.1 ([97.3](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.3), accessed 2026-12-05).

### 3.3 Beacons on 33 cm

- 97.203(a): any Technician or higher may be a beacon. (b): "A beacon must not concurrently transmit on more than 1
  channel in the same amateur service frequency band, from the same station location." (c): 100 W max.
- 97.203(d): "A beacon may be automatically controlled while it is transmitting on the 28.20-28.30 MHz, 50.06-50.08 MHz,
  144.275-144.300 MHz, 222.05-222.06 MHz or 432.300-432.400 MHz segments, or on the 33 cm and shorter wavelength bands."
  So the whole of 33 cm is open to automatically controlled beacons.
- 97.203(e): written notice to NRAO Green Bank before an automatically controlled beacon in the National Radio Quiet
  Zone. (f): must cease on notice from a Regional Director. (g): "A beacon may transmit one-way communications."
  ([97.203](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.203), accessed 2026-12-05)

### 3.4 Automatic control

- 97.109(d): "Only stations specifically designated elsewhere in this part may be automatically controlled."
  ([97.109](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.109), accessed 2026-12-05)
- 97.221(a): "This rule section does not apply to an auxiliary station, a beacon station, a repeater station, an earth
  station, a space station, or a space telecommand station." (b): "A station may be automatically controlled while
  transmitting a RTTY or data emission on the 6 m or shorter wavelength bands". 33 cm qualifies. 97.221 grants
  automatic control, not one-way authority (inference: one-way authority must still come from 97.111(b) or another
  section).
  ([97.221](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.221), accessed 2026-12-05)
- Repeaters, 97.205: may be automatically controlled ((d)); a repeater "simultaneously retransmits the transmission of
  another amateur station" (97.3(a)(40)). Not this design (inference).
  ([97.205](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.205), accessed 2026-12-05)
- Space stations, 97.207(c): 33 cm is not in the authorized list
  ([97.207](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.207), accessed 2026-12-05).

### 3.5 Station identification

- 97.119(a): "Each amateur station, except a space station or telecommand station, must transmit its assigned call sign
  on its transmitting channel at the end of each communication, and at least every 10 minutes during a communication
  ... No station may transmit unidentified communications or signals".
- 97.119(b)(3): "By a RTTY emission using a specified digital code when all or part of the communications are
  transmitted by a RTTY or data emission". (b)(1): CW; automatic ID keyer speed "must not exceed 20 words per minute".
  (b)(2): phone in English.
  ([97.119](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.119), accessed 2026-12-05)
- Inference: a continuous stream must carry the call sign at least every 10 minutes and at the end, in CW or in a
  "specified digital code" (97.309(a): Baudot, AMTOR, ASCII). Whether an ASCII call sign inside a LoRa or custom frame
  meets (b)(3) is not settled by any source I found; a periodic CW ID avoids the question.

## 4. Third-party traffic, pecuniary interest, other services

### 4.1 Rule text

- 97.3(a)(47): "Third party communications. A message from the control operator (first party) of an amateur station to
  another amateur station control operator (second party) on behalf of another person (third party)."
- 97.115(a)(1): third-party messages may go to "Any station within the jurisdiction of the United States."
  97.115(c): "No station may transmit third party communications while being automatically controlled except a station
  transmitting a RTTY or data emission."
  ([97.115](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.115), accessed 2026-12-05)
- 97.113(a)(2): no "Communications for hire or for material compensation, direct or indirect, paid or promised".
  (a)(3): no "Communications in which the station licensee or control operator has a pecuniary interest, including
  communications on behalf of an employer", with four narrow exceptions (drills, selling ham gear, teaching, W1AW-style
  bulletins). (a)(5): no "Communications, on a regular basis, which could reasonably be furnished alternatively through
  other radio services."
- 97.113(c): "No station shall retransmit programs or signals emanating from any type of radio station other than an
  amateur station", except listed government weather/propagation and spacecraft items.
  ([97.113](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.113), accessed 2026-12-05)
- 97.1(a) purpose: "a voluntary noncommercial communication service"; 97.3(a)(4) amateur service is for people
  interested "solely with a personal aim and without pecuniary interest."
  ([97.1](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.1),
  [97.3](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.3), accessed 2026-12-05)
- FCC 23-93 para. 18 restated (a)(3) and (a)(5) in 2023 (Section 1.3).
- HamWAN's reading of (a)(3): "you may not operate a business over HamWAN", while "personal communication with a
  business is allowed" ([hamwan.org](https://hamwan.org/Administrative/Internet%20and%20Part%2097.html), accessed 2026-12-05).

### 4.2 Questions this raises for the design (inference)

- **Who signs?** If the ham station transmits signatures made by other people's devices (product users), the ham
  station transmits a message on behalf of others. 97.3(a)(47) defines third-party traffic as going to "another amateur
  station control operator". Here the receivers are not amateur stations. That makes it unclear whether this is
  third-party traffic at all, or a transmission to non-amateurs, which 97.111(a) does not list outside emergencies.
- **Retransmission (97.113(c)).** If signatures are produced by a Part 15 radio and relayed on air by the ham station,
  that may be "signals emanating from" a non-amateur station. If the signatures reach the ham station by wire or
  internet, the rule may not reach it. No source addresses this.
- **Pecuniary interest (97.113(a)(3)).** If the licensee or control operator works for, owns, or profits from
  the commercial product, authenticating that product's traffic looks like a communication in which they have a pecuniary
  interest. The text has no product-testing exception beyond (a)(3)(i) drills.
- **Other services (97.113(a)(5)).** The design's own fallback (S6: signatures on a second license-free channel or
  pre-placed at pairing) is evidence that the service "could reasonably be furnished alternatively through other radio
  services". That weighs against regular use of ham spectrum for it.
- **Personal experiment vs product.** A licensee running a personal, non-commercial experiment that signs their own
  traffic is a different fact pattern from a product feature. The rules do not draw the line in these terms; the FCC
  has not addressed it in any source found.

## 5. Ham transmissions supporting a non-amateur (Part 15) system

### 5.1 Meshtastic's licensed mode

- User config docs: "If you are a licensed ham operator and have considered the privileges and restrictions of using
  Meshtastic with a ham license, enable this flag." Related settings: "User: LongName (Should be your Call Sign)",
  "Channel: PSK (Should be Empty, removing encryption)". CLI: "Enable Ham Mode, set name to license, disable
  encryption", `meshtastic --set-ham 'CALLSIGN'`.
  ([Meshtastic User config](https://meshtastic.org/docs/configuration/radio/user/), accessed 2026-12-05)
- FAQ: "Plain-Text Only ... On amateur radio bands, encryption is illegal." citing 97.113(a)(4); "Your call sign will be
  publicly transmitted at least once every 10 minutes at minimum." citing 97.119(a).
- FAQ on interoperability: "regulations in some countries restrict licensed operators from relaying messages from
  unlicensed stations or transmitting messages from licensed stations without including a call sign. ... Consequently,
  interoperability between these modes is not a planned feature."
  ([Meshtastic FAQ](https://meshtastic.org/docs/faq/), accessed 2026-12-05)
- So Meshtastic keeps licensed and unlicensed nodes apart and does not use ham mode to support the encrypted Part 15
  mesh. Its licensed-mode signing (PR #10969) signs plaintext that is itself sent in licensed mode (Section 1.5).
- CVE-2025-55292: a forged NodeInfo could set the licensed flag and downgrade DMs
  ([GHSA-45vg-3f35-7ch2](https://github.com/meshtastic/firmware/security/advisories/GHSA-45vg-3f35-7ch2), accessed 2026-12-05).

### 5.2 Same hardware, two rule parts

- On 902-928 MHz the same radio can run under Part 15 (15.247) or Part 97. 15.247(a)(2): "Systems using digital
  modulation techniques may operate in the 902-928 MHz ... The minimum 6 dB bandwidth shall be at least 500 kHz."
  ([47 CFR 15.247](https://www.ecfr.gov/current/title-47/section-15.247), accessed 2026-12-05)
  A 2026-09-17 Hackaday article notes Meshtastic's 250 kHz default against that 500 kHz figure and reports no FCC action
  ([Hackaday](https://hackaday.com/2026/09/17/fcc-ism-rules-may-shatter-lora-mesh-communities/), accessed 2026-12-05).
  This is a Part 15 question for the data path and is outside this pack, but it affects the premise.
- HamWAN list members describe keeping Part 97 for the last RF hop and running crypto on Part 15/ISM links
  ([HamWAN PSDR list thread](https://mailman.hamwan.org/hyperkitty/list/psdr@hamwan.org/thread/CXB3NIQWFKPO4OIMNPZML6Y33PGYLDJB), accessed 2026-12-05; list opinion only).
- I found no FCC or ARRL document that addresses a ham station carrying authentication or control data for a separate
  encrypted Part 15 system. 97.111(a)(3) allows exchanges with other FCC-regulated services only "while providing
  emergency communications" ([97.111](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.111), accessed 2026-12-05).

## 6. Receiving and transmitting

- 47 USC 301: "No person shall use or operate any apparatus for the transmission of energy or communications or signals
  by radio ... except under and in accordance with this chapter and with a license" (or rule-authorized exemption)
  ([47 USC 301](https://www.law.cornell.edu/uscode/text/47/301), accessed 2026-12-05). The licensing requirement is
  framed around transmission (inference: receive-only needs no license).
- 97.5(a): the station must be under the physical control of a licensee "before the station may transmit"
  ([97.5](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.5), accessed 2026-12-05).
- Context only. 47 USC 605(a) does not apply to radio communication "transmitted by an amateur radio station operator"
  ([47 USC 605](https://www.law.cornell.edu/uscode/text/47/605), accessed 2026-12-05). 18 USC 2511(2)(g)(ii)(III)
  permits intercepting radio communication transmitted "by a station operating on an authorized frequency within the
  bands allocated to the amateur, citizens band, or general mobile radio services"
  ([18 USC 2511](https://www.law.cornell.edu/uscode/text/18/2511), accessed 2026-12-05).
- Receivers sold as products: 47 CFR 15.101 requires SDoC or certification for receivers that tune 30-960 MHz;
  "Scanning Receiver: Certification" ([47 CFR 15.101](https://www.ecfr.gov/current/title-47/section-15.101), accessed 2026-12-05).
  An equipment authorization, not an operator licence.
- Transmitting: 97.7: "When transmitting, each amateur station must have a control operator" who holds a licence grant.
  97.105(a): "The control operator must ensure the immediate proper operation of the station, regardless of the type of
  control." (b): only to the extent of "the privileges authorized for the class of operator license held by the
  control operator." Technician privileges include all of 902-928 MHz under 97.301(a).
  ([97.7](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.7),
  [97.105](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.105),
  [97.301](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.301), accessed 2026-12-05)

## 7. Requirement table

Status words: ALLOWED per text / PROHIBITED per text / UNCLEAR. "Per text" means the eCFR wording read on its face, not
an FCC interpretation.

| # | Requirement of the design | Rule | Status | Question to ask (FCC WTB Mobility Division, or ARRL Regulatory Information) |
|---|---|---|---|---|
| 1 | Transmit on 902-928 MHz with a Technician licence | 97.301(a) | ALLOWED per text (outside White Sands area and Region 2 limits, 97.303(n)(2)) | none |
| 2 | Avoid CO/WY sub-segments and White Sands area; 50 W within 241 km of WSMR | 97.303(n), 97.313(g) | ALLOWED per text with siting limits | none |
| 3 | Data emission on 33 cm with no symbol-rate cap | 97.305(c)(5)(ii), 97.307(f)(7) | ALLOWED per text | none |
| 4 | Use LoRa on the ham path | 97.3(c)(8), 97.311, 97.313(j) | UNCLEAR (SS or data; 10 W cap if SS) | Is LoRa CSS an "SS" emission under 97.3(c)(8)? |
| 5 | Transmit signatures in the clear (public algorithm, public keys) | 97.113(a)(4), 97.309(b) | ALLOWED per text when the signed message is also in the clear (no hidden plaintext); no FCC statement | Is a digital signature, with no encrypted payload, "encoded for the purpose of obscuring" meaning? |
| 6 | Signatures over a message that is encrypted and not on the ham channel | 97.113(a)(4); DA 13-1918 para. 6 | UNCLEAR | Does authenticating encrypted traffic carried elsewhere make the ham transmission part of an obscured communication? What record satisfies 97.309(b)(3)? |
| 7 | One-way, continuous stream | 97.113(b), 97.111(b) | UNCLEAR, no listed category fits cleanly (see 3.2) | Can a beacon (97.203) carry signature data as an "experimental activity"? Any other one-way basis? |
| 8 | Intended receivers are non-ham Meshtastic users | 97.3(a)(10), 97.113(b), 97.111(a) | UNCLEAR, risk of "broadcasting" | Is a one-way data stream intended for unlicensed receivers "intended for reception by the general public"? |
| 9 | Automatic control | 97.109(d), 97.203(d), 97.221(b) | ALLOWED per text as a beacon or as a data station on 33 cm; 97.221 gives no one-way authority | Can a 97.221 station transmit one-way, or only as a beacon? |
| 10 | Beacon power and channel | 97.203(b),(c) | ALLOWED per text up to 100 W, one channel per band per location | none |
| 11 | ID every 10 min and at end | 97.119(a),(b) | ALLOWED per text with CW ID; UNCLEAR for in-frame ASCII ID inside LoRa | Does an ASCII call sign in a LoRa frame meet 97.119(b)(3)? |
| 12 | Signatures made by other people's devices | 97.3(a)(47), 97.115 | UNCLEAR (receivers are not amateur stations) | Is relaying non-licensee signatures third-party traffic, and to whom? |
| 13 | Signatures produced by a Part 15 radio and relayed on ham | 97.113(c) | UNCLEAR | Is that retransmission of "signals emanating from" a non-amateur station? |
| 14 | Licensee or operator linked to the commercial product (commercial product) | 97.113(a)(2)-(3), 97.1, 97.3(a)(4) | PROHIBITED per text where the licensee or control operator has a pecuniary interest; ALLOWED per text only for a personal, non-pecuniary experiment | Does a personal experiment by a person with a stake in the product count as pecuniary interest? |
| 15 | Regular service that Part 15 could carry | 97.113(a)(5) | UNCLEAR, leans against (the design has a Part 15 fallback) | Is a ham signature channel "reasonably furnished alternatively" when a Part 15 path exists? |
| 16 | Receive-only nodes, no licence | 47 USC 301, 97.5, 97.7 | ALLOWED per text (no licence to receive) | none; product receivers need 15.101 authorization |
| 17 | Licensed control operator responsible | 97.7, 97.105 | ALLOWED per text | none |

## Summary wording (inference)

- Signatures in the clear: not prohibited by the text; no FCC statement either way.
- This design as specified (one-way, continuous, to unlicensed receivers, authenticating encrypted Part 15 traffic,
  inside a commercial product): not clearly authorized by the text. Rows 7, 8, 14 and 15 are the weak points, not the
  signatures themselves.
- Closest fit to the text: a personal, non-commercial, experimental 33 cm beacon with a CW ID and a published format,
  signing traffic that is also available in the clear. That is a different system from the one in the packet.

## Open questions

1. Has the FCC ever ruled on, or answered in a letter, whether a digital signature is "encoded for the purpose of
   obscuring" meaning? None found.
2. Does a signature over ciphertext sent on another service count as part of an obscured communication?
3. What does "a record, convertible to the original information" (97.309(b)(3), 97.311(c)(3)) mean for a signature
   whose signed message is encrypted?
4. Can a 33 cm beacon carry a continuous data stream whose purpose is authentication, or must a beacon's purpose stay
   "observation of propagation and reception or other related experimental activities"?
5. Is a stream intended for any unlicensed Meshtastic receiver "broadcasting" under 97.3(a)(10)?
6. Is LoRa CSS an SS emission for 97.3(c)(8), 97.311 and the 10 W cap of 97.313(j)?
7. Does relaying signatures made by unlicensed users' devices fall under third-party rules, 97.113(c), or neither?
8. Where is the line between a licensee's personal experiment and a pecuniary interest, when the licensee also builds
   the product?
9. Does the Part 15 fallback (S6) make the ham path a communication "which could reasonably be furnished alternatively
   through other radio services" (97.113(a)(5))?
10. What is the status of the FCC 23-93 FNPRM (2 m/70 cm symbol rate) and of NextNav's 900 MHz proposal (both affect
    the band plan for this design)?
11. Does the Meshtastic data path at 250 kHz meet 15.247(a)(2) (500 kHz minimum) or another Part 15 basis? (Outside
    this pack; it affects the premise.)

## Weak evidence

- No FCC ruling on the 2019 NYU declaratory-ruling petition was found. Searches: ARRL news, FCC 23-93 text, general web
  search ([search hits incl. ARRL 2019 articles](https://www.arrl.org/news/fcc-asked-to-clarify-amateur-rules-governing-encrypted-or-encoded-messages), accessed 2026-12-05).
  I did not search ECFS docket 16-239 filing by filing, so a later Bureau letter could exist.
- No FCC text on "digital signature" or "authentication" in the amateur service was found. Searched: eCFR Part 97 text,
  FCC 23-93, DA 13-1918, web searches. Absence is not proof.
- All signature-positive sources (Perens, Rietta, HamWAN, Meshtastic PRs) are community or individual readings.
  Opposing readings exist on the HamWAN list ("not legal in Part 97 for any purpose as I read it", per search summary
  of [HamWAN PSDR list](https://mailman.hamwan.org/hyperkitty/list/psdr@hamwan.org/thread/W4PR65XRJKXTHCNCTDNP4ODNJDTDIH3E), accessed 2026-12-05; I did not open that message to quote it directly).
- A HamWAN list post reportedly relays an FCC enforcement official saying encryption for purposes other than obscuring
  meaning was acceptable; this is second-hand and was seen only in a search summary, so I did not rely on it.
- No ARRL QST or ARRL Letter article specifically on Meshtastic, LoRa or signatures on 33 cm was found.
- The FCC consumer guide on interception returned HTTP 403; Section 6 relies on statute text instead.
- NextNav proceeding status (draft NPRM at OIRA in 2026) came from a search summary of trade-press pages, not FCC
  documents; treat as unverified.
- The ARRL 2019 Board reaffirmation is reported by ARRL news, not by Board minutes I read.
- DA 95-2106 surfaced in a search but is a scanned PDF I could not read; not used.

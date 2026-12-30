![OpenASC Logo](git-assets/openasc-logo.svg)

# OpenASC-Catalogs

OpenASC is an open-source set of threat, control and asset catalogs for automotive cybersecurity. It assists on finding, assessing and reducing security threats, and it uses classifications such as STRIDE and MITRE ATT&CK®. It supports the risk assessment and TARA work in Clause 15 of **ISO/SAE 21434** and the threat and mitigation requirements of **UN Regulation No. 155**, while some controls also help with the software update practices in **UN Regulation No. 156**. 

## Features
- **Threat Catalog**: A list of interconnected automotive threats. They are classified with STRIDE and MITRE ATT&CK® and mapped to the UN R155 Annex 5 threat categories.
- **Control Catalog**: Standard security controls (cryptographic, hardware, process) that lower how feasible an attack is. They are mapped to the UN R155 mitigations.
- **Asset Catalog**: A list of the physical and logical parts of the vehicle, covering different E/E architectures.
- **Capability Taxonomy for Graphs**: One strict syntax (`Action:Class:Domain`) with 8 actions, 8 asset classes and 8 domains. It is kept small on purpose; the few combinations whose meaning is not obvious are listed under "The Verbs". Tools use it to build attack paths. Threats use `requires` and `grants`. Controls use `denies` and `overriddenBy`, which act as gates, and `detects` for what they only notice.
- **AI Vector Integration**: The schema can feed embedding models that run on your own machine, for example to rank threats by relevance.
- **JSON Schema Validation**: Every catalog is checked against strict JSON Schemas, so the data stays consistent and easy for programs to read.

## Project Structure
```text
catalogs/         # The main catalogs for assets, threats, and controls, plus property-rubric.json
schemas/          # JSON Schemas for assets, threats, and controls
scripts/          # Validation and path report scripts (npm run validate:all, npm run report:paths)
tools/lint/       # The semantic lint (npm run lint:semantics)
.github/workflows # Runs validation and the strict lint on every push and pull request
LICENSE.md        # MIT License
package.json      # Project metadata and scripts
README.md         # Project documentation
CONTRIBUTING.md   # Project contribution guide
```

## Getting Started

### Prerequisites

* Node.js (v16 or later recommended)

### Install Dependencies

```sh
npm install
```

### Validate Catalogs

```sh
# Validate threats catalog
npm run validate:threats

# Validate controls catalog
npm run validate:controls

# Validate assets catalog
npm run validate:assets

# Validate all catalogs
npm run validate:all

# Validate, then run the semantic lint; fails on every ERROR and WARN finding (this is what CI runs)
npm test
```

## Catalog Formats

* **Assets**: Defined in `catalogs/assets.json`, validated by `schemas/asset.schema.json`.
* **Threats**: Defined in `catalogs/threats.json`, validated by `schemas/threat.schema.json`.
* **Controls**: Defined in `catalogs/controls.json`, validated by `schemas/control.schema.json`.

---

## Automotive Threat Modeling Taxonomy

To let tools build attack paths in a structured way, OpenASC writes every capability in one short, strict form: **`Action:Class:Domain`**.

The taxonomy groups very specific technologies into 8 classes. This lets you model older E/E architectures, modern software-defined vehicles (SDVs), hardware fault injection and post-quantum cryptography (PQC) threats with the same rules.

This is a **$8 \times 8 \times 8 \times 88$ Matrix**: 8 actions, 8 classes, 8 domains and a curated list of 88 tags (see §4).

* **The Structure ($8 \times 8 \times 8$):** The strict syntax **`Action:Class:Domain`**. The set of possible capabilities is small and fixed, so a path search always finishes and cannot loop forever. Older combustion-engine architectures and modern SDVs are modeled with the same rules. `Domain` also accepts a reserved wildcard (`*`) for platform-level capabilities that do not belong to one domain. See §3 below for how it matches.
* **The Tags (88):** A list of engineering tags (`metadata: string[]`). They name the exact protocol, hardware or mechanism involved. For example, they split a general "network inject" into `CAN / CAN-FD / CAN-XL` and `Automotive Ethernet`.

### 1. ALLOWED ACTIONS (The Verbs)

There are exactly 8 actions, and each one is different from the others. This makes a threat model say *how* the attack works.

* **`Extract`**: Read data or code at rest. This can be a file, a memory dump or a key recovered by side-channel analysis. Asking a system or network what is there also counts, such as a port scan. Reading data while it is being sent is `Intercept`.
* **`Intercept`**: Read data or code in transit. Examples are listening on a CAN bus or recording a radio link. With `Interface` and `Compute` it is the position for this: at a connector, in radio range, or at the pins of an opened control unit. Changing or adding messages is `Inject`.
* **`Modify`**: Alter data or code at rest. Examples are patching firmware, editing a log or overwriting a variable in RAM. Changing a message while it is being sent is `Inject`.
* **`Inject`**: Put malicious data or commands into a system. The target takes in something false by itself, such as forged bus messages, requests to a diagnostic port, a false sensor signal or a prepared USB stick. Changed software is `Modify`, even when it arrives as an update.
* **`Disrupt`**: Use up resources or deny service. Examples are flooding a bus, jamming a radio link, cutting a wire or deleting data.
* **`Execute`**: Run any code or commands. This can be a program on a control unit or a command that moves an actuator. Getting more rights is `Elevate`.
* **`Elevate`**: Gain more privileges or change the logical state. The attacker gets rights they should not have, or gets around a security check, such as becoming root or skipping a signature check.
* **`Fault`**: Physically change the state of the hardware. A voltage glitch or a laser, for example, makes it skip a check, leak a key or crash. `Fault:Compute` means this has worked. If the only goal is to stop a service, it is `Disrupt`.

Some combinations have a fixed meaning in the catalog:

* **`Elevate:Interface`**: acting with a legitimate user's rights through an app, a user interface or an API: a stolen account, an insider, a missing authorization check, a relayed key, a signed-in session left behind. The system serves this user normally, so encryption and allowlists do not stop them. The domain says whose rights they are: `External` a vehicle owner or another customer, `Backend` staff, developers, dealers and workshops, `Body` the holder of the key, `Infotainment` the user signed in at the head unit, `Telematics` the backend or the app as the vehicle sees them.
* **`Execute:Network`**: malware using the cellular link or the internet as its own connection, to receive orders or to send data out. Encryption and file permissions do not stop it; rules for outgoing connections do.
* **`Execute:Interface`**: malware receiving orders or sending data out over something nearby, such as a Bluetooth device, a USB stick or a radio broadcast. A firewall does not stop it. Strict Wi-Fi, Bluetooth and USB settings do, except for a broadcast that the vehicle only receives.
* **`Execute:Peripheral`**: an actuator that moves or a vehicle function that runs because the attacker wants it to, such as braking, unlocking the doors or starting the vehicle.
* **`Extract:Interface`**: the login of a person, such as a password or a one-time code, however the attacker got it: typed into a phishing page, captured on a phone, stolen from a computer or found in open storage. Multi-factor authentication stops it; hardware that protects keys in the vehicle does not. `External` means a vehicle user, `Backend` staff and partners. A key taken out of a control unit or a server is `Extract:Crypto`.
* **`Extract:Compute`**: what a running system tells about itself: processes, software versions, its own connections and network settings. Nothing stored is taken, so encryption and file permissions do not stop it; a strict policy that hides the system from an app does.
* **`Extract:Network`**: what a network tells when somebody scans it: which devices, addresses and services answer. Firewalls and segmentation hide them, and an intrusion detection system notices the scan.
* **`Inject:Interface`**: being able to send requests to a port, a radio or a management interface, for example with a tool on the OBD-II port, a device in radio range or a connection to another server (`Backend`). In `Telematics` it is the cellular radio link, for example with a false base station, or the connectors of an opened telematics unit; a tool on the OBD-II port does not have it.
* **`Inject:Memory`**: a storage medium that is plugged in and read, such as a prepared USB stick. A USB device that poses as a keyboard or a network adapter is `Inject:Peripheral`.
* **`Inject:Executable`**: bringing in software that is genuine and signed, but the wrong version (rollback). Secure boot accepts it; only anti-rollback protection denies it.
* **`Inject:Data`**: false content that a component believes, such as poisoned training data, a manipulated delivery from a supplier, a forged V2X message, false charging values or text an assistant follows as an instruction. A message that only has to get onto a network is `Inject:Network`.
* **`Intercept:Crypto`**: a secret read while it travels, such as a session key, a token or a password sent over a bus. `Extract:Crypto` is the same secret taken from where it is stored.
* **`Elevate:Crypto`**: an access or integrity check that no longer protects, such as a guessed seed and key, a skipped signature check or a weak algorithm. The pair does not say which check it is, so look at the entry before you connect two steps.
* **`Inject:Crypto`**: a genuine proof that the attacker holds and can send again: a recorded key-fob code, an authenticated frame or a login token. It is valid, only old, so authentication accepts it; counters, time stamps and one-time values deny it.
* **`Intercept:Compute`**: physical access to the hardware: an opened control unit, probes on its pins, access to a server rack. Glitching a chip, rewriting it and reading it out start here.
* **`Intercept:Interface`**: the position to listen: connected to a port or a bus, or in radio range of a link. Reading the messages is the next step, `Intercept:Network`.
* **`Disrupt:Interface`**: a jammed connection, such as the radio of the key, the cellular link or the communication with a charging station. A jammed sensor or GNSS receiver is `Disrupt:Peripheral`.
* **`Execute:Compute`**: code that runs outside the control of the operating system, such as code written straight into RAM, in the firmware of a modem, on a second controller or in a TEE.
* **`Elevate:Compute`**: control below the operating system, for example after leaving a virtual machine, in a TEE, or over a chip after a fault. A container shares the kernel of its host, so leaving one gives `Elevate:Executable`.
* **`Modify:Compute`**: swapped or added hardware, such as a manipulated control unit, an implant on the board or an emulator in a sensor cable.
* **`Inject:Peripheral`**: false input to a sensor, such as a false GNSS signal or a manipulated road sign. In `Infotainment` it is a USB device that poses as a keyboard or a network adapter, in `External` a false device outside the vehicle, such as a manipulated charging station.
* **`Intercept:Data`**: the content of a session that was meant to stay private: read by a false charging station at the other end, or recorded now and decrypted later ("harvest now, decrypt later").
* **`Modify:Network`**: changed routing or filter rules in a gateway, a firewall or a switch. Changing the messages themselves is `Inject:Network`.
* **`Elevate:Network`**: a channel that runs with weaker protection than intended, for example after a protocol downgrade, or because nothing proves who sent a message.

### 2. ALLOWED ASSET CLASSES (The Nouns)

* **`Compute`**: Physical processing units. This is hardware such as an MCU, a SoC or an HSM, and the control units and servers built with it. The code that runs on it is `Executable`.
* **`Memory`**: Physical storage hardware. This is the storage and its raw content, such as RAM, flash, EEPROM or a USB stick. Use it for work on addresses or a whole memory image. A file, program or key that is read or changed as such is `Data`, `Executable` or `Crypto`.
* **`Peripheral`**: Edge hardware components. They sense or move something, such as cameras, radar, brakes and door locks. A radio that only measures (GNSS, UWB ranging) and a device connected from outside (charging station, USB keyboard) belong here too.
* **`Network`**: Communication channels, inside the vehicle or across outside trust boundaries. These are the connections and the messages on them, such as a CAN bus, the cellular link or an API. The routing and filter rules of a gateway belong here too.
* **`Interface`**: Physical access points and logins. This is an entry point into a system, from outside or inside the vehicle: a connector (OBD-II, USB, debug pads), the radio of a wireless link (cellular, Bluetooth, vehicle key), a management interface or the login of a person. With `Extract` and `Elevate` it means a person's access. The messages that travel through it are `Network`.
* **`Executable`**: Compiled software, logic or running instructions. This is code that runs or is meant to run: bootloaders, firmware, operating systems, apps and backend services, with their images and update packages.
* **`Data`**: Passive information at rest. Examples are configuration, calibration values, logs and personal data. Machine learning models and FPGA bitstreams count too. Data being sent is `Network`, except in `Inject:Data` and `Intercept:Data`.
* **`Crypto`**: Cryptographic security material. These are keys, certificates and passwords, and the seeds and random numbers they are made from, whether stored or being sent. A login taken from a person is `Extract:Interface`.

### 3. ALLOWED DOMAINS (The Trust Boundaries)

* **`Powertrain`**: Propulsion, energy, and battery management. This includes the motor, the battery and charging. The charging station is `External`, the immobilizer is `Body`.
* **`Chassis`**: Steering, braking, and suspension. Their control units and actuators belong here too, and so does the airbag control unit.
* **`Body`**: Lighting, access, and comfort systems. Examples are door locks, keyless entry, the digital key, the immobilizer and lights. The key in the driver's pocket is `External`.
* **`Infotainment`**: User interfaces, displays, and cabin OS. This is what the driver and passengers use, such as displays, USB ports and head unit apps, with the personal data stored there. The phone itself is `External`.
* **`ADAS`**: Autonomous driving, perception, and decision algorithms. This covers driver assistance too: the cameras, radar and LiDAR, and the software that decides when to steer or brake.
* **`Telematics`**: External connectivity and gateway routing. This is the telematics unit with its cellular link, the GNSS receiver and the V2X unit. The central gateway with its routing and firewall rules also belongs here, even when it is a separate control unit.
* **`Backend`**: OEM or third-party cloud infrastructure and services. This covers the servers and services of the manufacturer, its suppliers and its dealers, such as OTA updates, customer accounts, staff portals and the systems that build and sign software. The code-signing keys and the training data for machine learning models are here too.
* **`External`**: Off-board entities. This is everything outside the vehicle that is not a backend server, such as charging stations, phone apps, key fobs and workshop testers. Bluetooth and Wi-Fi around the vehicle, V2X messages on their way and the vehicle-to-backend connection are here too.
* **`*` (wildcard)**: Used for capabilities and assets that do not belong to one domain. This is a part that exists in every domain, such as a debug port or a device key. It is a placeholder, not a ninth domain: a tool makes one instance per domain. The `domain` enum therefore has 9 values, but only 8 are vehicle domains.

**How wildcards match:** when a tool checks whether a capability an attacker holds (from a threat's `grants`) meets a capability that is required (in another threat's `requires`, or in a control's `denies`, `detects` or `overriddenBy`), it first replaces every `*` with the domain of the instance being checked (see "Per-domain instances" below). Only then does it compare the `domain` fields. A `*` on either side becomes that domain. So in the Infotainment instance, a held `Modify:Memory:*` is `Modify:Memory:Infotainment` and meets exactly that. A named domain only ever matches itself. `action` and `assetClass` are never wildcards: they must match exactly. This keeps each comparison cheap and stops one capability from quietly meeting every action and class in a domain. If a threat or control really covers several actions or classes, write an explicit `OR` (in `requires` or `overriddenBy`) or list several entries (in `grants` or `denies`) instead of using a wildcard.

**Per-domain instances: `*` is a placeholder for one domain (catalog 2.0)** Many threats in the catalog are generic technique templates, such as runtime memory tampering or privilege escalation through a compromised executable. How they work does not depend on which vehicle domain hosts them, so their `requires` and `grants` use `*`. A tool treats such an entry as a **template** and makes **one instance per domain**, replacing every `*` in it (on the `requires` side and the `grants` side, and for controls in `denies`, `detects` and `overriddenBy`) with that domain. `T.06.1` in Telematics needs `Execute:Executable:Telematics` and gives `Elevate:Executable:Telematics`; the same entry in Powertrain is a separate step with its own domain. An instance never mixes domains, so a capability granted in one domain never meets a requirement in an unrelated one. Entries that name their domains are used as written, and they are the **only** way from one domain to another. A control is instantiated the same way: getting past Secure Boot in Telematics does not get past it in Powertrain. A control instance acts only in its own domain: of the capabilities in `denies` and `detects`, the Chassis instance uses those written with `*` or with `Chassis`, and a `*` in `overriddenBy` means Chassis there. An instance with nothing left in both lists does nothing and is not used. A control without any `*` is not a template: it exists once and is used as written. (Catalog 1.x said to resolve `*` once per analysis, for the domain being studied. That is the special case of an analysis that never leaves one domain, and it gives the same answers there.)

**Do not use `domain: "*"` on both `requires` and `grants` for a threat that moves the attacker from one domain to another.** An instance binds every wildcard to its one domain. A threat with `*` on both sides can therefore only mean "same domain in, same domain out". It cannot describe a move between domains, whatever its `description` says. If the move is one specific case (for example, code execution in Telematics that lets the attacker inject messages in Powertrain through a gateway), use named domains on the sides that need them. If the threat is a generic template for a mechanism that can bridge several domains (for example, a Central Gateway that relays between the segments it connects), list every domain it could reach as separate named entries: an `OR` of named domains in `requires`, or several named entries in `grants`. Do not rely on `*`. A project catalog that uses such a template for one real vehicle should shorten the list to the domains its gateway really connects, instead of keeping the full list from the template.

**Links between domains.** A link, such as the connection between the vehicle and the cloud, has an end in each domain it joins and a path in between (`External`). A threat that attacks the link itself, by intercepting or altering what travels over it, lists the capability for every end it touches. For the vehicle-to-cloud link that means `Telematics` and `Backend`, next to `External` for the path. Sending into the backend this way (`Inject:Network:Backend`) is left out, because it also means a place inside the network of the backend; a changed request only reaches a public service there (T.06.15). This is the same wide approach as for the gateway above: a project catalog can shorten the list. The same information also passes through the vehicle's own networks. The generic sniffing threats (written with `*`) cover that, one analysis domain at a time.

**Instances that mean nothing.** Some templates describe something that exists only on control units and vehicle buses, such as UDS, bus-off or a CAN flood. A template always has an instance in every domain, so these have one in `Backend` and `External` too. There, read the text in its general sense (a guessed password instead of a guessed seed and key, a flooded server network instead of a flooded bus), and remove the instance from a project where it has none.

**Domains on controls.** Use `*` in a control's `denies` and `overriddenBy` unless the control itself is tied to one domain, or to the border between two. A control describes a mechanism (input validation, a file system check, an allowlist), and the mechanism works the same in every domain. Keep a named domain only when the control's own text ties it there. A project catalog can narrow a control to the domains it really has, in the same way as for a template threat.

A control that exists only in part of the system names those domains in `denies` and `detects` and keeps `*` in `overriddenBy`. SecOC, for example, names the five domains with vehicle buses (Powertrain, Chassis, Body, Infotainment, ADAS): a SecOC key stolen in Body gets past SecOC in Body, not in Chassis, and SecOC does nothing on a cellular link or in the backend. Telematics is left out there because its network capabilities also stand for the link to the outside. A watchdog works in every ECU, so it names Telematics too, but not Backend and External.

**Bypassing a control.** A control falls when what it rests on can be changed: rules and policy fall to `Modify:Data`, certificates and trust stores to `Modify:Crypto`, and the chain ends at hardware that cannot be changed (HSM, TPM, OTP, eFuses), which denies `Modify:Crypto` and falls to `Fault:Compute`. Hands on the board (`Intercept:Compute`) also get past a discrete TPM, whose bus can be probed, and past keys that the main processor uses in clear. Encryption also falls to whoever runs code where the data is used in clear. A bypass must not need something the control itself denies. List a bypass only when it really defeats the control, or when an attacker who holds it already reaches what the control denies by a route the control does not see. For example, whoever runs code on the host reads the data without breaking its encryption. Do not list a capability just because an unrelated attacker happens to hold it. That would switch the control off for every other attacker who holds it too. A named domain in `overriddenBy` counts in every instance of the control, so name one only for something that defeats the control everywhere, such as the signing key in the `Backend`; otherwise use `*`. When a control is linked to a threat it cannot stop, correct what the threat grants or what the control denies instead.

**When a control counts for a threat.** A tool links a control to a threat when both of these hold:

1. The control `denies` (or `detects`) at least one capability the threat `grants`, after every `*` is replaced with the domain of the instance. A capability with a named domain counts only in the instance of that domain.
2. The attacker is not already past the control. Take one way to meet the threat's `requires` and add the other capabilities the same threat grants: at least one such way must leave the control's `overriddenBy` unmet. Ways that no chain of threats can reach do not count. For `detects`, leave the other granted capabilities out: an alarm raised during the step stands, even if the step then gives the means to silence the monitor.

So a control that is bypassed by what the threat needs or brings along is not linked to it, even if it denies one of its grants. It can still stop an earlier or a later step of the same attack.

### 4. ALLOWED METADATA (The Engineering Tags)

When you write an Asset, Threat or Control in the JSON catalogs, pick the tags that apply from this curated list of 88. This keeps AI and UI filters accurate.

* **1. In-Vehicle Networking (IVN)**: `CAN / CAN-FD / CAN-XL`, `Automotive Ethernet`, `LIN`, `FlexRay`, `SerDes`, `PCIe`, `SPI / I2C / I3C`, `UART / USART`, `CXPI`, `SENT / PSI5`, `TSN / AVB (Time-Sensitive Networking)`
* **2. Wireless & External RF**: `Cellular`, `Wi-Fi`, `Bluetooth / BLE`, `UWB`, `NFC / RFID`, `GNSS`, `LF / RF`, `V2X`, `Satellite`, `mmWave`, `RKE / PEPS (Keyless Entry)`
* **3. Data & App Protocols**: `UDS`, `DoIP`, `SOME/IP`, `DDS`, `MQTT / AMQP`, `XCP / CCP`, `J1939 / FMS`, `ISO 15118 / OCPP`, `gRPC / REST`, `LWM2M / OMA-DM`, `OTA / SOTA / FOTA`
* **4. Interfaces & Diagnostics**: `OBD-II`, `JTAG / cJTAG`, `SWD`, `USB`, `HDMI / DisplayPort`, `Audio Jacks / A2B`, `EVSE Plug / Wireless Charging`, `Trailer Socket`, `Media Slots`, `Diagnostic Pads`
* **5. Hardware & Silicon**: `MCU`, `MPU`, `SoC`, `HPC / Zonal Controller`, `GPU / NPU`, `Sensor / Actuator`, `Transceiver / PHY`, `Flash / RAM / EEPROM`, `FPGA`, `eFuse / OTP`, `LiDAR / Radar / Camera`
* **6. Software Environments**: `RTOS`, `HLOS`, `Hypervisor`, `Container`, `Bootloader`, `Middleware`, `App / Service`, `Kernel / Driver`, `ML Model / Weights`, `Config / Calibration File`, `SBOM / Software Composition`, `LLM / Conversational AI`
* **7. Security Mechanisms**: `HSM / SHE`, `TEE`, `TPM / SE`, `SecOC`, `MACsec / IPsec`, `TLS / DTLS`, `Secure Boot`, `TRNG / PRNG`, `PUF`, `IDS / IPS`, `OAuth / OIDC / SAML`
* **8. Cryptographic Assets**: `PKI / Certificates`, `Symmetric Keys`, `Asymmetric Keys`, `Hashes`, `MAC / HMAC / CMAC`, `Digital Signatures`, `Nonces / IVs`, `Passwords / PINs`, `Tokens / API Keys`, `Seeds / RoT Data`, `Session Keys / Ephemeral Secrets`

### 5. ALLOWED CONTROL TYPES

Every control has one of these 4 types in `controlType`. A capability does not contain the type.

* **`Preventive`**: Stops the attacker (e.g., encryption, a firewall).
* **`Detective`**: Notices an attack but does not stop it (e.g., intrusion detection, logging).
* **`Corrective`**: Limits the damage or gets things working again (e.g., a watchdog, a backup).
* **`Organizational`**: Something people do (e.g., software testing, supplier security).

The type does not decide what a control does on an attack path. That is in its `denies` and `detects`, see "Capability Fields" below.

---

## Graph-Ready Schema & Capability Model

Tools such as the [openasc.org](https://openasc.org) Playground read the catalog schema to build attack paths. The fields below say how catalog entries depend on each other. You need to understand them to contribute correct entries.

### Capability Fields

**On Threat entries:**

* **`requires`**: A condition (an `AND` / `OR` tree of `Action:Class:Domain` nodes) that says what the attacker must already be able to do before this threat can run. `AND` means all listed capabilities are needed. `OR` means any one is enough. A single capability can be written directly, without a wrapper.
* **`grants`**: The `Action:Class:Domain` capabilities the attacker gains when the threat succeeds. Tools use these to chain threats into multi-step attack paths: what one threat `grants` can satisfy another threat's `requires`. 

**On Control entries:**

* **`denies`**: The `Action:Class:Domain` capabilities this control stops the attacker from gaining. A control that denies a capability blocks every attack path that comes after it.
* **`detects`**: The capabilities this control notices when an attacker gains them, without stopping them (IDS, logging, monitoring). Detection never cuts a path. Tools may raise the attack potential of a watched step. A `Detective` control must have `detects` and must not have `denies`; other controls may have both.
* **`overriddenBy`**: A condition that says what the attacker would need to get around this control completely. It models controls that work only under certain conditions, and their weak points. A control that declares no `overriddenBy` is a deliberate hard block: nothing in the catalog can defeat it, and tools show it that way (in this catalog, every control that denies something must declare one; lint rule S28 checks it). A declared bypass must not need a capability that the control itself denies, because such a bypass can never be met.

On an attack path, these fields count and not the `controlType`:

| The control lists | On an attack path |
|---|---|
| `denies` | It blocks the step until the attacker gets past it (`overriddenBy`). The step is then at least as hard as the control. |
| `detects` | It never blocks. The step is at least as hard as the control, because the attacker has to stay unnoticed. |

The type alone would not be enough. The Vehicle Security Operations Center (C.22) is `Organizational` but only detects, and Jamming Detection and Connectivity Fallback (C.03.18) is `Corrective` and does both. In a `Corrective` control, `denies` says which loss does not last.

So a corrective or an organizational control can block a step just like a preventive one. In practice it may be less certain. Software testing, for example, never finds every flaw. The openasc.org Playground treats all types the same, but another tool may treat organizational controls as weaker.

**On any entry (structure fields):**

* **`refines`** (threats and controls): the id of the parent entry. It is always the entry's own id without its last `.n` part (`C.05.2` refines `C.05`). An entry that others refine is an *umbrella*: a category or tactic heading (`T.16` Lateral Movement, `C.05` Digital Signature), not a concrete mechanism. Chain the concrete entries below it. The openasc.org tool never suggests an umbrella as a step in an attack path, and the semantic lint (`npm run lint:semantics`) does the same.
* **Two views of the same step**: T.01 to T.06 follow STRIDE, T.07 to T.20 follow the Auto-ISAC Automotive Threat Matrix, whose names and copies stay as published. A step that both know therefore appears twice, such as glitching (T.02.5 and T.12.5) or a kernel flaw (T.06.1 and T.12.3). Pick the one that fits your method and count it once.
* **`partOf`** (assets): the id of the asset that contains this one (`A.022` is part of `A.040`). It is only a cross-reference for organisation and plays no part in capability matching.

### The CIANA Properties - `compromises` / `protects` / `cybersecurityProperties`

Threats, controls and assets each carry a list of properties from the same 5 values: `Confidentiality`, `Integrity`, `Availability`, `Authenticity` and `Non Repudiation`. The field name is different for each type, because each one relates to the property in a different way:

* **Threat `compromises`**: the properties this threat breaks when it succeeds. It must list every property that its `grants` break directly under the table below (for example, a threat that grants `Extract:Crypto` lists `Confidentiality`; lint rule S6b).
* **Control `protects`**: the properties this control defends. It should agree with its `denies` and `detects`: list the main property of each, and none that neither of them supports under the table below.
* **Asset `cybersecurityProperties`**: the properties the asset needs to stay trustworthy, whatever the threat or control. This is the asset's own baseline security need. Code, message flows and keys always include `Authenticity`, records that serve as evidence include `Non Repudiation`, and every listed property should be one that some threat can break.

The values are shared because the idea (confidentiality, integrity and so on) is the same. 

### Layers of an attack path (catalog 2.0)

A realistic path has layers, and the catalog is written so that the capabilities follow them:

1. **Access** - the starting points, the only threats with no `requires`. Each one declares an **`attackVector`** (ISO/SAE 21434 Annex G, attack-vector based approach): `Network` (remote, over a public or cellular network), `Adjacent` (in radio or sensor range, such as Bluetooth or Wi-Fi), `Local` (a local interface or media in the cabin) or `Physical` (hands on the vehicle or the hardware). Starting points give **access** in a named domain (`Inject`/`Intercept:Interface`, `Intercept:Compute` for hands on a board, `Extract:Interface:External` for a phished password, `Inject:Peripheral` for a sensor that is fed false input, `Inject:Data:Telematics` for a forged V2X message, `Disrupt` for a jammed radio link or a flooded service) or, for a remotely reachable service, what that service gives away: user-level code execution in the domain that exposes it (Telematics, Infotainment, Backend), or data and functions the service hands to the wrong caller. Access that was never taken away (the app of a former owner) and a delivery the manufacturer takes for genuine (`Inject:Data:Backend`) are starting points as well. So are malware on a workshop tool (T.06.24) and passwords stolen from the computer of an employee (T.04.14): the first gives the port of the vehicle, the second a password. Starting points never give root, keys, code changes or a fault in the vehicle or the backend; lint rule S22 checks this.
2. **Exploit** - needs access in a domain and gives `Execute:Executable` there.
3. **Escalate** - `Execute` to `Elevate` in the same domain. Whoever gets root with a debugger on the opened unit runs programs with T.10.1.
4. **Move** - named-domain entries only. Domains behind the central gateway are reached through Telematics (gateway routing): root on the gateway/TCU gives `Inject:Network` in the vehicle domains and, for diagnostic requests, `Inject:Interface`; root on an ECU of another domain, together with a key the gateway accepts or a defeated access check of the gateway, can change the gateway's filter rules (T.13.2) and then move on through it (T.06.7). OTA delivery from the Backend needs the signing key **and** control of the delivery path.
5. **Impact** - `Modify:Executable/Data/Crypto`, `Execute:Peripheral`, `Inject:Peripheral`, `Disrupt:*` in the target domain. Changed software gives nothing before it runs: the step from `Modify:Executable` to `Execute` and `Elevate:Executable` is T.02.16. Secure Boot denies the change and so cuts everything after it. Some threats list the capability they use once more in `grants`, so that the controls that act on it are shown at the threat where engineers look for them: Secure Boot at T.02.16, SecOC at T.02.19, T.20.7 and T.20.8, multi-factor authentication at T.01.2 and T.01.19, USB protection at T.09.4, authenticated diagnostics at T.20.3, build and supplier security at T.02.23 and T.09.8. This gives the attacker nothing new.

Physical attacks on a board (debug ports, flash extraction, glitching) need `Intercept:Compute` in that domain first, which only physical access gives: to the vehicle for the in-vehicle domains (T.06.6), to the server site for the Backend (T.06.12). Plugging a tool into the OBD-II port (T.06.16) gives the port, not the board. Fault injection (`Fault:Compute`) is a step of its own (T.02.5), not something access hands out. `npm run report:paths` prints, per attack vector and domain, the round in which key capabilities are first held; lint rule F2 warns when a remote path to code changes in Powertrain, Chassis, Body or ADAS takes fewer than 3 steps.

**Diagnostic writes.** Changing memory, code or configuration over the network with standard diagnostics needs an unlocked session: a way to send requests, over the vehicle network (`Inject:Network`) or in a diagnostic session (`Inject:Interface`, for example a tool on the OBD-II port), **and** a key (`Extract:Crypto`) or a defeated access check (`Elevate:Crypto`). This is where authenticated diagnostics cuts the path. Message authentication on the bus (SecOC) does not, because it does not cover diagnostic requests.

### Capabilities and Compromised Properties

A tool can let an engineer set a goal such as "lose Integrity on Executable in Powertrain". To do that it must know which capabilities count as that loss. The capability alone decides this, using the table in [`catalogs/property-rubric.json`](catalogs/property-rubric.json). A granted `Action:Class` counts as losing the properties listed in its row. `compromises` is not used for this. `compromises` stays the threat's damage list for the TARA. It should include what the threat's own grants directly break, and it may add what later steps lead to. For example, a code-execution threat may list Confidentiality, because the attacker can then read what the host holds.

| Granted capability | Counts as compromising |
|---|---|
| `Extract`, `Intercept` (any class) | Confidentiality |
| `Modify` (any class) | Integrity |
| `Modify:Executable`, `Modify:Crypto` | Integrity, Authenticity (tampered code or keys are no longer authentic) |
| `Modify:Data` | Integrity, Non Repudiation (`Data` includes records and logs) |
| `Inject` (any class) | Integrity, Authenticity (spoofed origin) |
| `Disrupt` (any class) | Availability |
| `Disrupt:Data` | Availability, Non Repudiation |
| `Execute:Network`, `Execute:Interface` | Confidentiality (data leaves the vehicle unnoticed) |
| `Execute`, `Elevate` (any class not listed in another row) | Integrity of the asset it acts on (code or privilege controlled by the attacker is already a loss of integrity) |
| `Elevate:Crypto` | Authenticity, Non Repudiation (acting under another's authority) |
| `Elevate:Interface` | Integrity, Authenticity (someone else acts as the user) |
| `Elevate:Network` | Authenticity, Non Repudiation (the channel no longer proves who is speaking) |
| `Fault` | Integrity, Availability, Authenticity, Confidentiality (a successful fault injection and what it can bring: corrupted or skipped computation, a bypassed check, a crash or reset, key leakage through DFA) |

The table is a default, not a fixed rule. A project whose TARA counts attacker code execution as a loss of every property can ship its own `property-rubric.json`. The openasc.org Playground also lets a user change single rows for one analysis. Only the changed rows are stored, and the goal is marked as using custom rules.


### Attack Potential Scoring

Threats (`attackFeasibility.attackPotential`) and controls (`attackFeasibilityReduction.attackPotentialReduction`) are rated with the attack potential of **ISO/SAE 21434 Annex G**. Five parts are rated: elapsed time (`ET`), specialist expertise (`SE`), knowledge of the item or component (`KoIC`), window of opportunity (`WoO`) and equipment (`Eq`). The number after the letters is the level, in the order of the standard. `0` is the easiest level for the attacker, and every step up is harder. What each level stands for is in Annex G.

**Controls.** Controls are rated like threats, but it works the opposite way. High levels on a threat mean that the attack is hard, so its feasibility is low. High levels on a control mean that it is hard to get past, so the control is strong. An attacker who has to get past a control needs at least its levels. They replace lower levels of the threat and are never added to them. `0` means the control does not make that part harder.

**One step at a time.** Rate each threat as if the attacker already holds what it `requires`. The effort for getting there is rated on the step that gives it. For example, reading a bus is easy for someone who is connected to it; getting connected is a threat of its own with its own window of opportunity. Tools combine the steps of a path, so counting the access twice would make long paths look harder than they are.

**The easiest realistic way.** Rate the easiest realistic way to carry out the attack, not the hardest. If a public exploit can be adapted in weeks, rate those weeks, even if finding a new flaw takes a year.

**Time and equipment.** Elapsed time includes the preparation. The rationale of a threat must name a time that fits its level (lint rule S32). For equipment, what counts is how hard it is to get. A CAN adapter or a diagnostic tool is standard equipment, while a debug probe or a software-defined radio is specialised.

### Impact Scoring

To align with ISO/SAE 21434, OpenASC rates damage in **Assets** from two points of view: `oem` and `roadUser`. A `supplier` view can be added.

Rate the damage on its own: what happens to the OEM or the road user when the property is lost. How likely the attack is, how many vehicles it reaches and which threats lead to the asset belong to the threat side and must not lower or raise the impact.

An asset with the domain `*` stands for a part that exists in every domain, such as firmware or a bus. It is rated by its worst realistic instance (firmware of the brakes, not of the seat heater). A project that uses it for one control unit lowers the rating to what fits there.

### Scalability

Every threat has a required `scalability` field with one of three values: `Single Vehicle`, `Limited Batch` or `Fleet-Wide`. It says how many vehicles the threat's *mechanism* can realistically reach, whatever the size of any one company's fleet. It is not the same as `attackFeasibility`, which rates the attacker's effort *for one attack*. `scalability` rates how many vehicles one successful exploit reaches without the attacker repeating the work.

* **`Single Vehicle`**: needs physical possession of, or closeness to, each target, and the work must be repeated for every extra victim (hardware fault injection, JTAG probing, chip decapsulation). The attacker's effort grows in step with the number of victims.
* **`Limited Batch`**: limited by something smaller than the whole fleet but bigger than one vehicle: one production run, hardware revision, region, backend tenant or campaign, or an RF-range attack (jamming, relay, V2X spoofing) that only reaches vehicles in range at that moment. Most MITRE-style follow-on techniques (persistence, discovery, defense evasion, lateral movement) are rated here by default. They work inside a vehicle that is already compromised, and they get their real reach from the initial-access threat that gave the foothold. They are not initial-access vectors themselves.
* **`Fleet-Wide`**: can be repeated remotely or across the whole system, with no need to be near a vehicle or hold it: a backend or cloud API flaw, a flaw in shared firmware that is identical on every unit, a compromise of the OTA or update channel, or a cryptographic weakness in a protocol used across the fleet.


### Threat Actors

Every threat also has a required `threatActors` list with one or more values. It says *who* would realistically carry out the threat and *why*. This is a third question, apart from `attackFeasibility` (how hard) and `scalability` (how far it reaches). The list leaves out skill labels such as "script kiddie". `attackFeasibility` already covers skill through its `specialistExpertise` and `equipment` parts, so this field is about motive and how the actor gets access, not ability.

* **`Nation-State / State-Sponsored`**: well-funded actors directed by a government, motivated by espionage, strategic disruption or sabotage. Use it only for threats that need a lot of skill or aim at high-value targets (root-of-trust material, supply-chain implants, backend infrastructure at scale), and not for every serious-sounding threat.
* **`Organized Cybercrime`**: motivated by money, for example through theft, fraud or extortion. This is the most widely used value, because most threats have some way to make money.
* **`Hacktivist`**: motivated by beliefs or politics. Prefers disruptive or visible results to quiet financial gain.
* **`Insider (Employee / Dealer / Supplier)`**: someone who misuses access they got through a job, a dealership or a supplier *relationship*. It does not mean "an attacker who already has code execution from an earlier step", because that applies to outside attackers too and says nothing about a relationship.
* **`Vehicle Owner / Authorized User`**: the vehicle's own legitimate holder acting against the interest of the OEM (or of a regulator or insurer), for example by unlocking paid features, odometer tampering or warranty fraud.

These values come from the ENISA Threat Landscape and from industry threat-intelligence lists (Nation-State, Organized Cybercrime, Hacktivist, Insider). We added Vehicle Owner / Authorized User, which is the automotive version of the "customer" threat source in NIST SP 800-30. Neither ISO/SAE 21434 nor SAE J3061 defines threat actors. ISO/SAE 21434 avoids the question by rating attack feasibility instead, and this catalog does that too. `threatActors` is our own addition on top of the standard, not a value taken from it.

---

## Disclosure

### AI-Assisted Development

Large Language Models (LLMs) helped write parts of the threat, control and asset entries. An expert has reviewed all catalog content against ISO/SAE 21434, common E/E architecture practice and established cybersecurity engineering practice.

Even so, the catalogs are large and technical, so **there may be errors, inaccuracies or missing items**. Check the entries against your own vehicle architecture, threat landscape and regulatory requirements before you use them in a formal TARA. OpenASC is a reference to start from. It does not replace the judgement of a qualified cybersecurity engineer.

We welcome and review corrections, improvements and new entries sent as pull requests.

---

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the guidelines.

## License

This project is licensed under the MIT License. See [LICENSE.md](LICENSE.md) for details.

## Author

[Stefanos Flokos](https://www.stefanosflokos.dev)

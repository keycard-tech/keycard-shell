# Keycard Shell Dev Firmware

## 1.5.4 (2026-11-12)

* [eth] decode Safe MultiSend calls
* [btc] support import of UR multisig output descriptors

## 1.5.3 (2026-11-12)

* [btc] fixes in taproot psbt parsing
* [iso7816] fix handling of cards with no PPS support
* [ui] shorter verification flow
* [db] rotate db keys

## 1.5.2 (2026-10-31)

* [btc] add address URI recognition
* [btc] add experimental btc-only build
* [misc] small fixes

## 1.5.1 (2026-10-28)

* [multisig] fix regression introduced in 1.5.0
* [multisig] support `h` notation for hardened keys
* [misc] add factory reset for Shell

## 1.5.0 (2026-10-26)

* [extra] added GapPGP support
* [bip39] during mnemonic import, the last word is now only selectable among valid ones
* [slip39] suggest last checksum word
* [ui] show Keycard applet version in info screen
* [btc] fix test network pairing QR

## 1.4.0 (2026-09-15)

* [keycard] support Keycard v4
* [btc] support Bitcoin Taproot (requires Keycard v4)
* [btc] support storing and managing multisig descriptors
* [core] add address verification by QR scan
* [eip712] more tolerant parser
* [ui] guided Verify flow
* [misc] various robustness improvements
* [ci] add bootloader to GitHub releases

## 1.3.0 (2026-05-11)

* [eth] support ERC-8213

## 1.2.1 (2026-04-09)

* [qr] increase maximum number of QR segments from 64 to 128 to allow larger tx

## 1.2.0 (2026-04-01)

* [ui] add mnemonic verification function in Settings -> Keycard
* [build] switch to Arm GNU Toolchain (15.2.rel1)
* [build] switch to CMake-based build system
* [ci] automate build reproduction on GitHub runners

## 1.1.3 (2026-03-20)

* [ui] add quick index selection in address screen
* [ui] fix multisig address display for BTC
* [ui] show addresses in quadruplets of alternating colors in signing screen

## 1.1.2 (2026-03-13)

* [ui] show fingerprint in main menu title bar if no card name set
* [ui] up/down keys allow changing brightness in QR output screen (indicator to come)
* [keycard] fix regression when setting card name
* [stm32] update toolchain to GNU Tools for STM32 (14.3.rel1)

## 1.1.1 (2026-02-27)

* [ui] add backslash to symbol keyboard
* [ui] raise BIP39 passphrase max length to 255 chars
* [misc] small fixes

## 1.1.0 (2026-02-06)

* [ui] add symbol layout to virtual keyboard
* [ui] improve device verification instructions
* [btc] allow export of multiple accounts
* [eth] allow export of legacy and ledger live accounts
* [misc] do not allow firmware downgrade

## 1.0.5 (2026-01-23)

* [btc] more robust BIP32 path handling
* [stm32] stricter MPU configuration
* [misc] small fixes

## 1.0.4 (2026-01-12)

* [ur] handle PSBT wrapped in #6.310 tag
* [btc] support Cove wallet

## 1.0.3 (2025-12-02)

* [eth] better signing UI for Uniswap execute
* [btc] fix issue with PSBT output record order
* [btc] remove unused taproot key from export

## 1.0.2 (2025-11-10)

* [ui] correct some copy
* [eip712] show hash for all EIP712 messages

## 1.0.1 (2025-10-29)

* [ui] fix verify device URL
* [eip712] handle EIP712 messages omitting verifyingContract/chainId fields

## 1.0.0 (2025-10-14)

* [ui] fix QR overlapping title in some cases
* [misc] update database and site public keys

## 0.10.6 (2025-10-01)

* [ui] maximize screen space used for QR output

## 0.10.5 (2025-09-24)

* [ui] update menu structure
* [usb] remove outdated code in EIP712 message signing

## 0.10.4 (2025-09-17)

* [ui] add inline help to "Connect software wallet" flow
* [ui] add software update instructions in device settings
* [ui] move informations and regulatory label to a different submenu
* [prefs] add the ability to disable all inline help

## 0.10.3 (2025-08-29)

* [eth] fix hex string hashing in EIP712
* [eth] remove outdated code
* [ui] rename "Scan QR transaction" to "Scan QR"

## 0.10.2 (2025-08-22)

* [usb] replace GET_ADDRESS command with GET_PUBLIC
* [usb] changed USB PID
* [usb] various bugfixes

## 0.10.1 (2025-08-14)

* [btc] better change output detection
* [btc] handle transactions with marker/flag fields
* [ui] add regulatory label screen
* [usb] detect charging status from VUSB_OK signal

## 0.10.0 (2025-08-06)

* [slip39] add support for SLIP39 seed generation
* [slip39] add support for SLIP39 import
* [core] increase stack size
* [stm32] run the firmware in HDPL3

## 0.9.20 (2025-07-11)

* [db] remove QR-based database upgrade
* [db] recognize and extract SafeTx EIP712 messages
* [ui] custom presentation for SafeTx messages
* [ui] refactor pager code
* [stm32] more conservative SPI clock

## 0.9.19 (2025-06-30)

* [ui] add SeedQR import flow
* [ui] check that PIN and Duress PIN do not match during onboarding
* [ui] fix some copy

## 0.9.18 (2025-06-23)

* [ui] mnemonic entry keyboard now skips disabled letters
* [ui] can now enter mnemonic without using long presses
* [ui] keyboard color and labels aligned to figma design
* [qr] implement scanning of non-UR QR (no UI yet)
* [bip39] implement decoding of SeedQR

## 0.9.17 (2025-06-13)

* [qr] allow scanning QR with up to 64 segments
* [ui] add ability to enter BIP39 passphrase
* [ui] add multiple suggestions to BIP39 mnemonic entry
* [ui] in BIP39 mnemonic entry disable letters that do not bring to valid words

## 0.9.16 (2025-06-06)

* [btc] fix hashing of WSH
* [btc] fix validation of Witness Scripts
* [btc] add support for MultiSig wallets
* [ui] improved experience when a wrong mnemonic is entered
* [ui] fix navigation in update ERC20 dialogs

## 0.9.15 (2025-05-29)

* [usb] correctly handle command reception when busy
* [usb] do not reset mainmenu upon receiving a command
* [keypad] bump long press threshold from 100ms to 200ms
* [ui] change keyboard layout and navigation
* [ui] fix cursor positioning in text inputs
* [ui] add prompt to empty text inputs
* [ui] add cancel buttons to QR screens
* [ui] better error message for BTC tx that cannot be signed
* [ui] better error message when inserting a card in wrong orientation
* [ui] add step indication to mnemonic backup
* [ui] add feedback to factory reset flow
* [ui] align colors to Figma design
* [ui] use larger font size for titles

## 0.9.14 (2025-05-15)

* [eth] add ABI database
* [eth] add formatting of ABI calls in transactions
* [ui] disable auto turn-off during mnemonic backup
* [iso7816] reduce max timeout from 30s to 1s
* [tools] update DB generation tool to include ABI data

## 0.9.13 (2025-04-17)

* [ui] Align duress PIN flow design
* [usb] add SIGN PSBT command to support BTC over USB
* [usb] add GET RESPONSE command to handle replies larger than 255 bytes

## 0.9.12 (2025-04-11)

* Add duress PIN during card setup

## 0.9.11 (2025-04-04)

* Recognize "unlimited" amounts
* Round decimals when amount does not fit
* Fix minor issues

## 0.9.10 (2025-03-27)

* Implement new device info screen
* Implement new ERC-20 update flow
* Implement help screen
* Implement new device verification flow
* Implement pairing with non-default password
* Implement USB cable plug/unplug detection
* Add ticker to BTC
* Minor fixes

## 0.9.9 (2025-03-20)

* Replace battery icons
* Replace fonts
* Implement new info dialogs
* Add action bar to all flows
* Add BIP39 verification
* Add success/error messages to Keycard init/load
* Require long press to proceed with factory reset
* (Almost) match mnemonic generation flow to design
* Match PIN/PUK confirmation to design
* Add prompt before setting pairing password
* Minor fixes

## 0.9.8 (2025-03-13)

* Implement all keyboard layouts (lower, upper, digit, mnemonic)
* Implement new progress screen
* Implement new brightness settings screen
* Replace all icons
* Adjust some theme colors
* Align message signing screen to design
* Add icon sprite sheet for ui testing (accessed by pressing cancel on main menu)
* More compact SN display

## 0.9.7 (2025-03-05)

* Tweak QR output for better scanning performance
* Implement new QR scan progress indicator
* Start aligning keyboard to design

## 0.9.6 (2025-02-27)

* Overhaul icon handling code
* Optimized font drawing
* Partially matched action bar to design
* Match PIN/PUK screens to design
* Match ERC20 approve to design
* Match EIP712 message to design

## 0.9.5 (2025-02-20)

* Change font to Inter
* Match title and action bar size to design
* Match menu implementation to design
* Match address QR and wallet connection QR to design
* Match ETH, ERC20 and Message transactions to design

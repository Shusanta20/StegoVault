# StegoVault

**Password-protected image steganography for local text and file storage.**

StegoVault combines RGB least-significant-bit (LSB) embedding with authenticated encryption. It is a desktop cybersecurity learning project built with Python, NumPy, Pillow, Tkinter and the cryptography library.

## Features

- Hide UTF-8 text, including multiline and international text, or the bytes of a local file.
- AES-256-GCM authenticated encryption with a password-derived key.
- Scrypt key derivation with a fresh random salt and a fresh random GCM nonce for each payload.
- Versioned, length-prefixed format instead of a fragile message delimiter.
- Capacity estimation and validation before embedding.
- PNG output; supports single-frame input images Pillow can decode, including JPEG, PNG and BMP.
- Preserves transparency when present; embedding changes normalized RGB channel values by at most one.
- GUI with Embed, Extract and Image analysis tabs, background jobs, password confirmation and explicit overwrite approval.
- CLI for capacity calculation, encoding, extraction and image comparison.
- MSE, PSNR, maximum channel difference and changed-channel statistics.
- Automated regression tests and GitHub Actions test matrix.

## How it works

```mermaid
flowchart LR
    A["Text or local file"] --> B["UTF-8 / binary payload"]
    B --> C["AES-256-GCM"]
    P["Password + random salt"] --> K["Scrypt"]
    K --> C
    C --> D["Versioned length header + ciphertext"]
    I["Cover image"] --> E["RGB LSB embedding"]
    D --> E
    E --> F["Lossless PNG"]
```

On extraction, StegoVault reads the header, validates the version and length, derives the key and authenticates the encrypted payload before presenting any recovered content. Incorrect passwords and modified encrypted data produce an error.

### Capacity

Each RGB channel stores one bit, so a width × height image has a raw capacity of:

```
floor(width × height × 3 / 8) bytes
```

The encrypted format consumes 56 bytes of overhead for text, plus the UTF-8 filename byte count for file payloads. StegoVault also caps payload data at 8 MiB and images at 25 million pixels.

| Dimensions | Raw capacity | Maximum text data |
|---|---:|---:|
| 512 × 512 | 98,304 bytes | 98,248 bytes |
| 1280 × 720 | 345,600 bytes | 345,544 bytes |
| 1920 × 1080 | 777,600 bytes | 777,544 bytes |

Capacity is measured in bytes, not characters. A small cover image cannot store large documents.

### Version 1 payload format (application v2.1)

| Field | Size | Notes |
|---|---:|---|
| Magic marker | 4 B | Identifies this format |
| Format version | 1 B | Version 1 |
| Scrypt salt | 16 B | Random per payload |
| AES-GCM nonce | 12 B | Random per payload |
| Encrypted length | 4 B | Big-endian byte count |
| Authenticated ciphertext | Variable | Payload type, filename length, filename, data and 16-byte authentication tag |

Header bytes are authenticated as associated data. The filename is inside the encrypted payload. Scrypt parameters for this format are `N=65536, r=8, p=1`; the derived AES key is 32 bytes.

### Image-quality analysis

StegoVault reports mean squared error (MSE), peak signal-to-noise ratio (PSNR), the fraction of changed RGB channels, and the maximum absolute channel difference. Higher PSNR and lower MSE indicate less RGB distortion; an identical RGB image has MSE 0 and infinite PSNR. These metrics do not measure detectability or semantic image quality.

## Usage

Launch the desktop app:

```bash
python stegovault.py
```

1. **Embed:** choose a cover image and output PNG; enter text or select a local file; enter and confirm a strong, unique passphrase; click **Check capacity** and **Encrypt & embed**.
2. **Extract:** select the encoded PNG, enter the original password, and click **Decrypt & extract**. View recovered text or choose an explicit destination with **Save recovered data**.
3. **Image analysis:** compare an original and modified image of identical dimensions.

### Command-line examples

```bash
python stegovault.py --help
python stegovault.py info cover.png
python stegovault.py encode-text cover.png encoded.png
python stegovault.py encode-file cover.png notes.pdf encoded_file.png
python stegovault.py extract encoded.png
python stegovault.py extract encoded_file.png --output recovered.pdf
python stegovault.py compare cover.png encoded.png
```

The CLI prompts for the password rather than accepting it as a command-line argument. CLI text entry accepts a single line; the GUI supports multiline text. Existing outputs are protected unless explicitly replaced (GUI confirmation or CLI `--overwrite`).

## Tests

```bash
python -m unittest -v
```

The suite covers Unicode, binary files, empty payloads, capacity, authentication, corrupted headers and ciphertext, transparency, image comparison, output protection and CLI behavior. Tests generate temporary fixtures and do not access personal files.

## Security model and limitations

- For authorized, local educational and personal privacy use. Do not embed data in images or files you lack permission to use.
- Steganography is not invisibility: basic sequential LSB embedding and the recognizable header can be detected by analysis. The encrypted length, salt and nonce are visible to an extractor.
- Encryption protects payload contents under the assumptions of AES-GCM and Scrypt; weak or reused passwords still permit offline password guessing. StegoVault is not independently security-audited.
- Preserve the exact encoded pixels. JPEG recompression, resizing, cropping, filters, social-media processing and some color conversions can corrupt hidden content.
- Covers are normalized to 8-bit RGB/RGBA. Image metadata and color profiles are not copied. Quality analysis compares normalized RGB, not metadata or alpha. Keep the original separately.
- The 8 MiB data and pixel-count limits constrain memory use. Processing is not streaming and may require significant RAM for large images.
- The app does not securely wipe plaintext from process memory, delete originals or automatically open recovered files. Keep recovered files in a trusted location.
- Losing a password means losing access to the encrypted payload. There is no password recovery or master key.

## Repository structure

```text
StegoVault/
├── stegovault.py
├── test_stegovault.py
├── requirements.txt
├── README.md
├── test_results.txt
├── .gitignore
└── .github/
    └── workflows/
        └── tests.yml
```

## Technologies

Python 3.11+, Tkinter, Pillow, NumPy, cryptography, unittest and GitHub Actions.

## References

- [Cryptography: authenticated encryption (AEAD)](https://cryptography.io/en/latest/hazmat/primitives/aead/)
- [Cryptography: key derivation functions](https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/)
- [Pillow documentation](https://pillow.readthedocs.io/)
- [NumPy documentation](https://numpy.org/doc/)

## Author

Shusanta Bargayary

Cybersecurity and Computer Science project.

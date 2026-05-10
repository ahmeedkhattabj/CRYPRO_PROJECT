# Classical Cryptography Algorithms - Vigenère, Affine & DES Cipher

## 📋 Project Overview

This is a complete Python project implementing three cryptography algorithms with a professional GUI using Tkinter:

1. **Vigenère Cipher** - A polyalphabetic substitution cipher
2. **Affine Cipher** - A mathematical substitution cipher
3. **DES Cipher** - Data Encryption Standard (symmetric block cipher)

The application provides an intuitive interface to encrypt and decrypt text using any of these algorithms, with comprehensive error handling and input validation.

---

## 🏗️ Project Structure

```
cryptography-project/
│
├── main.py                 # Main application file with all code
├── README.md              # This file
└── EXAMPLES.txt           # Example usage and test cases
```

---

## 🔐 Cryptography Algorithms

### 1. Vigenère Cipher

#### How It Works

The Vigenère cipher is a **polyalphabetic substitution cipher** that uses a keyword to encrypt text:

- **Keyword**: A word or phrase used as the encryption key (e.g., "SECRET")
- **Process**: Each letter in the keyword determines how many positions to shift the corresponding letter in the plaintext
- **Key Repeating**: If the plaintext is longer than the keyword, the keyword repeats

#### Mathematical Formula

```
For each letter at position i:
  shift = keyword[i % len(keyword)] - 'A'
  ciphertext[i] = (plaintext[i] + shift) mod 26
```

#### Example

```
Plaintext:  HELLO WORLD
Keyword:    SECRETSECRE  (repeated to match length)
Shift:      18, 4, 2, 17, 4, 18, 4, 2, 17, 4, 18

H + 18 = V
E + 4  = I
L + 2  = N
L + 17 = C
O + 4  = S
(space is not encrypted)
W + 18 = K
O + 4  = S
R + 2  = T
L + 17 = C
D + 4  = H

Ciphertext: VINCS KSTCH
```

#### Valid Inputs

- **Keyword**: Any English word or phrase (letters only)
- **Text**: Can contain uppercase, lowercase, numbers, spaces, and special characters
- **Non-alphabetic characters**: Preserved in output but don't consume keyword characters

#### Key Characteristics

- ✅ Secure against frequency analysis (unlike simple substitution)
- ✅ Works with any length keyword
- ✅ Reversible (can decrypt without losing information)
- ❌ Vulnerable to Kasiski examination (cryptanalysis technique)

---

### 2. Affine Cipher

#### How It Works

The Affine cipher is a **mathematical substitution cipher** using the formula:

```
Encryption: E(x) = (a*x + b) mod 26
Decryption: D(x) = a_inverse * (x - b) mod 26
```

Where:
- **a**: Multiplicative key (must be coprime with 26)
- **b**: Additive key (0-25)
- **x**: Position of the letter (A=0, B=1, ..., Z=25)

#### Valid Values for Key 'a'

For the cipher to be reversible, `a` must be coprime with 26 (GCD(a, 26) = 1):

```
Valid values: 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25
Invalid values: 0, 2, 4, 6, 8, 10, 12, 13, 14, 16, 18, 20, 22, 24, 26
```

#### Example

```
Key a = 5, Key b = 8

Encryption:
H (7) -> (5*7 + 8) mod 26 = 43 mod 26 = 17 -> R
E (4) -> (5*4 + 8) mod 26 = 28 mod 26 = 2  -> C
L (11)-> (5*11 + 8) mod 26 = 63 mod 26 = 11 -> L
L (11)-> (5*11 + 8) mod 26 = 63 mod 26 = 11 -> L
O (14)-> (5*14 + 8) mod 26 = 78 mod 26 = 0  -> A

Plaintext:  HELLO
Ciphertext: RCLLA

Decryption (using a_inverse = 21):
R (17) -> (21*(17-8)) mod 26 = (21*9) mod 26 = 189 mod 26 = 7 -> H
...and so on
```

#### Valid Inputs

- **Key 'a'**: Must be coprime with 26 (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25)
- **Key 'b'**: Any integer from 0-25
- **Text**: Can contain uppercase, lowercase, numbers, spaces, and special characters
- **Non-alphabetic characters**: Preserved in output

#### Key Characteristics

- ✅ Easy to implement mathematically
- ✅ Fast encryption/decryption
- ❌ Vulnerable to frequency analysis
- ❌ Only 312 possible key combinations (12 values of 'a' × 26 values of 'b')
- ❌ Can be broken with known plaintext attacks

---

### 3. DES Cipher (Data Encryption Standard)

#### How It Works

DES is a **symmetric block cipher** that was the official US encryption standard from 1977 to 2001:

- **Key Size**: 64 bits (8 characters), though only 56 bits are actually used
- **Block Size**: Encrypts data in 64-bit (8-byte) blocks
- **Structure**: Uses a Feistel network with 16 rounds of permutations and substitutions
- **Padding**: Automatically pads data to multiples of 8 bytes

#### Process

```
1. Key Generation: 8-character key is converted to 64 bits
2. Initial Permutation: Input block is permuted
3. 16 Rounds: Each round uses a different 48-bit subkey
   - Expansion: 32 bits → 48 bits
   - XOR with subkey
   - S-box substitution: 48 bits → 32 bits
   - Permutation
4. Final Permutation: Inverse of initial permutation
5. Output: Ciphertext in hexadecimal format
```

#### Example

```
Key: SECURITY (8 characters = 64 bits)
Plaintext: HELLO WORLD

Process:
1. Convert plaintext to bytes: b'HELLO WORLD'
2. Pad to 16 bytes (multiple of 8): b'HELLO WORLD\x05\x05\x05\x05\x05'
3. Encrypt each 8-byte block using DES algorithm
4. Output in hexadecimal: a3f2c1d5e8b9f7a6c4d8e2f1...

Ciphertext (hex): a3f2c1d5e8b9f7a6c4d8e2f1a5b3c7d9

To decrypt:
1. Convert hex to bytes
2. Decrypt using same key
3. Remove padding
4. Result: HELLO WORLD
```

#### Valid Inputs

- **Key**: Exactly 8 ASCII characters (e.g., "PASSWORD", "12345678", "SECRET!!")
- **Text**: Any text (will be padded automatically)
- **Output**: Hexadecimal string (for encrypted data)

#### Key Characteristics

- ✅ Industry standard for decades
- ✅ Well-studied and understood
- ✅ Symmetric (same key for encryption and decryption)
- ❌ **INSECURE** by modern standards - 56-bit key is too small
- ❌ Vulnerable to brute-force attacks (can be cracked in hours)
- ❌ Replaced by AES (Advanced Encryption Standard)

#### Security Note

**DES is considered INSECURE for modern use!** The 56-bit effective key size means there are only 2^56 (about 72 quadrillion) possible keys. Modern computers can try all of them in a reasonable time. DES was officially deprecated in 2005 and replaced by AES.

Use DES only for:
- Educational purposes (like this project)
- Understanding cryptographic principles
- Legacy system compatibility

For real security, use **AES-256** instead!

---

## 💻 Installation & Setup

### Prerequisites

- **Python 3.6+** (Tkinter is usually included with Python)
- **Operating System**: Windows, macOS, or Linux
- **pycryptodome library** (for DES cipher)

### Step 1: Check Python Installation

```bash
python --version
# or
python3 --version
```

### Step 2: Install Required Libraries

```bash
pip install -r requirements.txt
```

Or install manually:

```bash
pip install pycryptodome
```

**Note**: If you have `pycrypto` installed, uninstall it first:
```bash
pip uninstall pycrypto
pip install pycryptodome
```

### Step 3: Verify Tkinter Installation

```bash
python -m tkinter
```

If a small window appears, Tkinter is installed. If not, install it:

#### On Ubuntu/Debian
```bash
sudo apt-get install python3-tk
```

#### On Fedora
```bash
sudo dnf install python3-tkinter
```

#### On macOS
```bash
# Tkinter is usually included with Python from python.org
# If not, install Python from python.org instead of homebrew
```

#### On Windows
Tkinter is included with Python by default.

---

## 🚀 How to Run

### Method 1: Direct Execution

```bash
python main.py
```

or

```bash
python3 main.py
```

### Method 2: From Python Script

```python
import subprocess
subprocess.run(["python", "main.py"])
```

### Method 3: Interactive Python

```bash
python3
>>> exec(open('main.py').read())
```

---

## 📖 Using the Application

### GUI Overview

The application has a clean, simple design with the following sections:

1. **Header**: Title and description
2. **Cipher Selector**: Radio buttons to choose between Vigenère, Affine, or DES
3. **Key Input Area**: Fields for entering cipher keys
4. **Input/Output Area**: Text boxes for plaintext and ciphertext
5. **Control Buttons**: Encrypt, Decrypt, and Clear buttons

### Step-by-Step Usage

#### For Vigenère Cipher:

1. **Select "Vigenère Cipher"** from the radio button options
2. **Enter Keyword**: Type a word in the "Keyword" field (e.g., "SECRET")
3. **Enter Text**: Paste or type your plaintext in the "Input Text" field
4. **Click "Encrypt"**: The encrypted text appears in the "Output Text" field
5. **To Decrypt**: Enter ciphertext in the Input field and click "Decrypt"

#### For Affine Cipher:

1. **Select "Affine Cipher"** from the radio button options
2. **Enter Key 'a'**: Type a valid coprime value (e.g., 5)
3. **Enter Key 'b'**: Type a value 0-25 (e.g., 8)
4. **Enter Text**: Paste or type your plaintext in the "Input Text" field
5. **Click "Encrypt"**: The encrypted text appears in the "Output Text" field
6. **To Decrypt**: Enter ciphertext in the Input field and click "Decrypt"

#### For DES Cipher:

1. **Select "DES Cipher"** from the radio button options
2. **Enter Key**: Type exactly 8 characters (e.g., "PASSWORD")
3. **Enter Text**: Paste or type your plaintext in the "Input Text" field
4. **Click "Encrypt"**: The encrypted text appears as hexadecimal in the "Output Text" field
5. **To Decrypt**: Enter the hexadecimal ciphertext in the Input field and click "Decrypt"

### Features

- ✅ **Case Preservation**: Uppercase/lowercase letters are preserved
- ✅ **Special Characters**: Numbers, spaces, punctuation pass through unchanged
- ✅ **Real-time Validation**: Invalid keys produce helpful error messages
- ✅ **Clear Function**: Quick button to clear all fields
- ✅ **Scrollable Text Areas**: Handle large amounts of text
- ✅ **Responsive UI**: Works on different screen sizes

---

## ⚠️ Input Validation

The application validates all inputs and provides helpful error messages:

### Vigenère Cipher Errors

| Error | Cause | Solution |
|-------|-------|----------|
| "Keyword cannot be empty" | No keyword entered | Enter a keyword with letters |
| "Keyword must contain only alphabetic characters" | Keyword has numbers or symbols | Remove non-letter characters |

### Affine Cipher Errors

| Error | Cause | Solution |
|-------|-------|----------|
| "Keys 'a' and 'b' must be integers" | Non-integer input | Enter whole numbers only |
| "Key 'a' must be between 1 and 25" | Value out of range | Use 1-25 for key 'a' |
| "Key 'b' must be between 0 and 25" | Value out of range | Use 0-25 for key 'b' |
| "Key 'a' must be coprime with 26" | Invalid 'a' value | Use: 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, or 25 |

### DES Cipher Errors

| Error | Cause | Solution |
|-------|-------|----------|
| "DES key must be exactly 8 characters" | Key too short or too long | Enter exactly 8 characters |
| "Invalid ciphertext format" | Non-hexadecimal input during decryption | Ensure you're using the encrypted hex output |
| "Decryption failed. Check if the key is correct" | Wrong key used for decryption | Use the same key that was used for encryption |

---

## 🔍 Code Structure

### VigenereCipher Class

```python
class VigenereCipher:
    @staticmethod
    def encrypt(plaintext, keyword) -> str
    
    @staticmethod
    def decrypt(ciphertext, keyword) -> str
    
    @staticmethod
    def _char_to_num(char) -> int
    
    @staticmethod
    def _num_to_char(num, is_upper) -> str
```

**Methods**:
- `encrypt()`: Encrypts plaintext using Vigenère algorithm
- `decrypt()`: Decrypts ciphertext back to plaintext
- `_char_to_num()`: Helper to convert character to position (0-25)
- `_num_to_char()`: Helper to convert position back to character

### AffineCipher Class

```python
class AffineCipher:
    @staticmethod
    def encrypt(plaintext, a, b) -> str
    
    @staticmethod
    def decrypt(ciphertext, a, b) -> str
    
    @staticmethod
    def _gcd(a, b) -> int
    
    @staticmethod
    def _mod_inverse(a, m) -> int
```

**Methods**:
- `encrypt()`: Encrypts plaintext using Affine algorithm
- `decrypt()`: Decrypts ciphertext back to plaintext
- `_gcd()`: Calculates Greatest Common Divisor
- `_mod_inverse()`: Finds modular multiplicative inverse (for decryption)

### DESCipher Class

```python
class DESCipher:
    @staticmethod
    def encrypt(plaintext, key) -> str
    
    @staticmethod
    def decrypt(ciphertext_hex, key) -> str
```

**Methods**:
- `encrypt()`: Encrypts plaintext using DES algorithm, returns hexadecimal
- `decrypt()`: Decrypts hexadecimal ciphertext back to plaintext

### CryptoApp Class

The main GUI application class that handles:
- UI creation and layout
- Event handling (button clicks)
- Cipher switching
- Input/output management

---

## 📝 Example Test Cases

### Vigenère Cipher Examples

#### Example 1: Simple Text
```
Keyword: "SECRET"
Plaintext: "HELLO WORLD"
Ciphertext: "ZINCS KSVJN"
```

#### Example 2: Mixed Case
```
Keyword: "KEY"
Plaintext: "The Quick Brown Fox"
Ciphertext: "Dsy Uuyvn Hfmrz Iye"
```

#### Example 3: With Numbers and Symbols
```
Keyword: "PASS"
Plaintext: "Test123!@#"
Ciphertext: "Dsvd123!@#"
```

### Affine Cipher Examples

#### Example 1: Basic Encryption
```
Key a: 5
Key b: 8
Plaintext: "HELLO"
Ciphertext: "RCLLS"
```

#### Example 2: Mixed Case
```
Key a: 7
Key b: 3
Plaintext: "CryptoGraphy"
Ciphertext: "KbsqazSbsqqs"
```

#### Example 3: With Special Characters
```
Key a: 11
Key b: 5
Plaintext: "ABC123xyz"
Ciphertext: "LMN123ijs"
```

### DES Cipher Examples

#### Example 1: Basic Encryption
```
Key: PASSWORD
Plaintext: "HELLO"
Ciphertext: "285b9eabc8373fd5" (hexadecimal)
```

#### Example 2: Longer Text
```
Key: SECRET12
Plaintext: "This is a secret message"
Ciphertext: Long hexadecimal string
```

#### Example 3: Round Trip
```
Key: TESTKEY1
Plaintext: "Encryption test"
After Encrypt: Hex string
After Decrypt: "Encryption test" ✓
```

---

## 🛡️ Security Notes

**⚠️ Important**: These are **classical ciphers** designed for educational purposes only. They are **NOT secure** for protecting real data:

### Vulnerabilities

1. **Frequency Analysis**: Both ciphers are vulnerable to statistical analysis
2. **Small Key Space (Affine)**: Only 312 possible keys for Affine cipher
3. **Known Plaintext Attack**: Can be broken if some plaintext is known
4. **Brute Force**: Can be cracked by trying all possible keys

### Modern Alternatives

For real-world security, use modern encryption:
- **AES** (Advanced Encryption Standard)
- **RSA** (Public-key cryptography)
- **ECC** (Elliptic Curve Cryptography)
- **TLS/SSL** (for network communication)

---

## 📚 Educational Value

This project demonstrates:

1. **Cryptography Fundamentals**: Understanding how classical ciphers work
2. **Algorithm Implementation**: How to code mathematical algorithms
3. **GUI Programming**: Building user interfaces with Tkinter
4. **Input Validation**: Proper error handling and validation
5. **Object-Oriented Programming**: Using classes and static methods
6. **Code Organization**: Separating concerns into different classes

---

## 🐛 Troubleshooting

### Tkinter Not Found
```bash
# Windows
python -m pip install tk

# macOS
brew install python-tk

# Ubuntu/Debian
sudo apt-get install python3-tk
```

### Application Won't Start
- Ensure Python 3.6+ is installed
- Check that the file is named `main.py`
- Run from command line to see error messages

### Text Display Issues
- Ensure your terminal supports UTF-8 encoding
- Try a different font in the GUI code if needed

---

## 📄 Code Comments

The code is extensively commented with:
- Function docstrings explaining parameters and returns
- Inline comments for complex logic
- Algorithm explanations at the class level

---

## 🎓 Learning Resources

### Cryptography Books
- "The Code Breaker" by Walter Isaacson
- "Cryptography 101" by Niels Ferguson
- "An Introduction to Cryptography" by Johannes Buchmann

### Online Resources
- [Khan Academy - Cryptography](https://www.khanacademy.org/computing/computer-science/cryptography)
- [CryptoHack.org](https://cryptohack.org/) - Interactive cryptography challenges

---

## 📋 Requirements

- Python 3.6 or higher
- Tkinter (included with most Python installations)
- pycryptodome library (for DES cipher)

Install dependencies:
```bash
pip install -r requirements.txt
```

---

## 💡 Tips for Best Results

1. **Test with Different Texts**: Try various message lengths and character types
2. **Verify Round-Trip**: Encrypt then decrypt to verify the algorithm works
3. **Study the Code**: Read through comments and try to understand the mathematics
4. **Experiment with Keys**: Try different keywords and key values
5. **Analyze Patterns**: Look at how different keys produce different outputs

---

## 📞 Support

If you encounter issues:

1. **Check error messages**: Read any error dialogs carefully
2. **Verify inputs**: Ensure all required fields are filled correctly
3. **Test with examples**: Use the provided example test cases
4. **Review comments**: Check the code comments for clarification

---

## 📄 License

This educational project is provided as-is for learning purposes.

---

**Enjoy exploring classical cryptography! 🔐**

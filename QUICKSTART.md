# Quick Start Guide - Classical Cryptography Application

## ⚡ Start in 4 Steps

### Step 1: Verify Python Installation
```bash
python --version
```
You should see Python 3.6 or higher. If not, install from [python.org](https://www.python.org)

### Step 2: Install Dependencies
```bash
pip install -r requirements.txt
```

Or manually:
```bash
pip install pycryptodome
```

### Step 3: Run the Application
```bash
python main.py
```

### Step 4: Start Encrypting!
- Choose a cipher (Vigenère, Affine, or DES)
- Enter your keys
- Type your message
- Click "Encrypt" or "Decrypt"

---

## 🔐 First Test: Vigenère Cipher

1. **Select** "Vigenère Cipher" (should be selected by default)
2. **Enter Keyword**: `SECRET`
3. **Enter Text**: `HELLO WORLD`
4. **Click** "Encrypt"
5. **Result**: `ZINCS KSVJN`
6. **Copy** the result to Input field
7. **Click** "Decrypt"
8. **Result**: `HELLO WORLD` ✓

---

## 🔐 First Test: Affine Cipher

1. **Select** "Affine Cipher"
2. **Enter Key 'a'**: `5`
3. **Enter Key 'b'**: `8`
4. **Enter Text**: `HELLO`
5. **Click** "Encrypt"
6. **Result**: `RCLLS`
7. **Copy** the result to Input field
8. **Click** "Decrypt"
9. **Result**: `HELLO` ✓

---

## 🔐 First Test: DES Cipher

1. **Select** "DES Cipher"
2. **Enter Key**: `PASSWORD` (exactly 8 characters)
3. **Enter Text**: `HELLO WORLD`
4. **Click** "Encrypt"
5. **Result**: Hexadecimal string (e.g., `3a5f8b2c9d1e4a7b...`)
6. **Copy** the hex result to Input field
7. **Click** "Decrypt"
8. **Result**: `HELLO WORLD` ✓

---

## ❓ Troubleshooting

### "python: command not found"
Try `python3 main.py` instead

### Tkinter window won't open
```bash
# Ubuntu/Debian
sudo apt-get install python3-tk

# Fedora
sudo dnf install python3-tkinter

# macOS
# Reinstall Python from python.org
```

### Keys don't work (Affine)
Remember: Valid 'a' values are: **1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25**

### DES key error
Make sure your key is **exactly 8 characters**. Not 7, not 9 - exactly 8!

### Missing pycryptodome
```bash
pip install pycryptodome
```

---

## 📚 More Examples

### Vigenère with Numbers & Symbols
```
Keyword: KEY
Input: Test123!@#
Output: Dsvd123!@#  (symbols preserved)
```

### Affine with Multiple Words
```
a: 7, b: 3
Input: The Quick Brown Fox
Output: Dlo Ysqkp Ucyff Ayo
```

### DES with Special Characters
```
Key: SECRET12
Input: Test@123!
Output: Hexadecimal string
```

---

## 💡 Tips

✅ **Case is preserved** - "Hello" stays lowercase for 'e', 'l', 'l', 'o'
✅ **Spaces/symbols preserved** - They pass through unchanged
✅ **Just alphabets encrypted** - Numbers and punctuation stay as-is
✅ **Use Clear button** - Quickly reset all fields

---

## 🎓 Learn More

Open `README.md` for detailed documentation
Open `EXAMPLES.txt` for comprehensive test cases

**Enjoy! 🔐**

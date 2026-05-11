"""
Classical Cryptography Algorithms - Vigenère, Affine, DES, and Bacon Cipher
Author: Cryptography Project
Description: A complete GUI-based implementation of Vigenère, Affine, DES, and Bacon ciphers
             with encryption and decryption capabilities.
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import string
import math
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad
import binascii


# ============================================================================
# VIGENÈRE CIPHER IMPLEMENTATION
# ============================================================================

class VigenereCipher:
    """
    Vigenère Cipher - A polyalphabetic substitution cipher.
    
    How it works:
    - Uses a keyword to shift each letter in the plaintext
    - The keyword is repeated to match the length of the message
    - Each letter in the keyword determines the shift for the corresponding letter
    - Non-alphabetic characters are ignored and not encrypted
    
    Example: Keyword "KEY", Message "HELLO"
    K -> shift 10, E -> shift 4, Y -> shift 24
    H(shift 10) -> R, E(shift 4) -> I, L(shift 24) -> J, L(shift 10) -> V, O(shift 4) -> S
    Result: "RIJVS"
    """
    
    @staticmethod
    def _char_to_num(char):
        """Convert a character to its position (A=0, B=1, ..., Z=25)"""
        return ord(char.upper()) - ord('A')
    
    @staticmethod
    def _num_to_char(num, is_upper):
        """Convert a number back to a character (0=A, 1=B, ..., 25=Z)"""
        char = chr(num % 26 + ord('A'))
        return char if is_upper else char.lower()
    
    @staticmethod
    def encrypt(plaintext, keyword):
        """
        Encrypt plaintext using Vigenère cipher.
        
        Args:
            plaintext (str): The text to encrypt
            keyword (str): The key for encryption
            
        Returns:
            str: The encrypted text
            
        Raises:
            ValueError: If keyword contains non-alphabetic characters
        """
        # Validate keyword
        if not keyword:
            raise ValueError("Keyword cannot be empty")
        
        if not all(c.isalpha() for c in keyword):
            raise ValueError("Keyword must contain only alphabetic characters")
        
        ciphertext = []
        keyword_index = 0
        
        # Process each character in plaintext
        for char in plaintext:
            if char.isalpha():
                # Get the shift amount from the keyword
                shift = VigenereCipher._char_to_num(keyword[keyword_index % len(keyword)])
                
                # Apply the shift
                char_num = VigenereCipher._char_to_num(char)
                encrypted_num = (char_num + shift) % 26
                
                # Convert back to character, preserving case
                encrypted_char = VigenereCipher._num_to_char(encrypted_num, char.isupper())
                ciphertext.append(encrypted_char)
                
                # Move to next keyword character
                keyword_index += 1
            else:
                # Non-alphabetic characters pass through unchanged
                ciphertext.append(char)
        
        return ''.join(ciphertext)
    
    @staticmethod
    def decrypt(ciphertext, keyword):
        """
        Decrypt ciphertext using Vigenère cipher.
        
        Args:
            ciphertext (str): The text to decrypt
            keyword (str): The key for decryption
            
        Returns:
            str: The decrypted text
            
        Raises:
            ValueError: If keyword contains non-alphabetic characters
        """
        # Validate keyword
        if not keyword:
            raise ValueError("Keyword cannot be empty")
        
        if not all(c.isalpha() for c in keyword):
            raise ValueError("Keyword must contain only alphabetic characters")
        
        plaintext = []
        keyword_index = 0
        
        # Process each character in ciphertext
        for char in ciphertext:
            if char.isalpha():
                # Get the shift amount from the keyword
                shift = VigenereCipher._char_to_num(keyword[keyword_index % len(keyword)])
                
                # Reverse the shift (subtract instead of add)
                char_num = VigenereCipher._char_to_num(char)
                decrypted_num = (char_num - shift) % 26
                
                # Convert back to character, preserving case
                decrypted_char = VigenereCipher._num_to_char(decrypted_num, char.isupper())
                plaintext.append(decrypted_char)
                
                # Move to next keyword character
                keyword_index += 1
            else:
                # Non-alphabetic characters pass through unchanged
                plaintext.append(char)
        
        return ''.join(plaintext)


# ============================================================================
# AFFINE CIPHER IMPLEMENTATION
# ============================================================================

class AffineCipher:
    """
    Affine Cipher - A substitution cipher using the formula E(x) = (ax + b) mod 26.
    
    How it works:
    - Uses two keys: 'a' (multiplicative) and 'b' (additive)
    - For each letter: ciphertext = (a * plaintext + b) mod 26
    - 'a' must be coprime with 26 (GCD(a, 26) = 1) for the cipher to be reversible
    - Valid values for 'a': 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25
    - 'b' can be any value from 0-25
    
    Example: a=5, b=8
    E(0) = (5*0 + 8) mod 26 = 8 -> I
    E(4) = (5*4 + 8) mod 26 = 28 mod 26 = 2 -> C
    """
    
    @staticmethod
    def _gcd(a, b):
        """Calculate the Greatest Common Divisor using Euclidean algorithm"""
        while b:
            a, b = b, a % b
        return a
    
    @staticmethod
    def _mod_inverse(a, m):
        """
        Find the modular multiplicative inverse of 'a' modulo 'm'.
        Returns the value x such that (a * x) mod m = 1.
        Returns None if inverse doesn't exist.
        """
        if AffineCipher._gcd(a, m) != 1:
            return None
        
        # Extended Euclidean Algorithm
        def extended_gcd(a, b):
            if a == 0:
                return b, 0, 1
            gcd, x1, y1 = extended_gcd(b % a, a)
            x = y1 - (b // a) * x1
            y = x1
            return gcd, x, y
        
        _, x, _ = extended_gcd(a % m, m)
        return (x % m + m) % m
    
    @staticmethod
    def encrypt(plaintext, a, b):
        """
        Encrypt plaintext using Affine cipher.
        
        Args:
            plaintext (str): The text to encrypt
            a (int): Multiplicative key (must be coprime with 26)
            b (int): Additive key (0-25)
            
        Returns:
            str: The encrypted text
            
        Raises:
            ValueError: If 'a' is not coprime with 26, or if a or b are invalid
        """
        # Validate parameters
        if not isinstance(a, int) or not isinstance(b, int):
            raise ValueError("Keys 'a' and 'b' must be integers")
        
        if a < 1 or a > 25:
            raise ValueError("Key 'a' must be between 1 and 25")
        
        if b < 0 or b > 25:
            raise ValueError("Key 'b' must be between 0 and 25")
        
        if AffineCipher._gcd(a, 26) != 1:
            raise ValueError(
                f"Key 'a' ({a}) must be coprime with 26. Valid values: 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25"
            )
        
        ciphertext = []
        
        # Process each character
        for char in plaintext:
            if char.isalpha():
                # Convert character to number (A=0, Z=25)
                char_num = ord(char.upper()) - ord('A')
                
                # Apply affine transformation: E(x) = (a*x + b) mod 26
                encrypted_num = (a * char_num + b) % 26
                
                # Convert back to character, preserving case
                encrypted_char = chr(encrypted_num + ord('A'))
                ciphertext.append(encrypted_char if char.isupper() else encrypted_char.lower())
            else:
                # Non-alphabetic characters pass through unchanged
                ciphertext.append(char)
        
        return ''.join(ciphertext)
    
    @staticmethod
    def decrypt(ciphertext, a, b):
        """
        Decrypt ciphertext using Affine cipher.
        
        Args:
            ciphertext (str): The text to decrypt
            a (int): Multiplicative key (must be coprime with 26)
            b (int): Additive key (0-25)
            
        Returns:
            str: The decrypted text
            
        Raises:
            ValueError: If 'a' is not coprime with 26, or if a or b are invalid
        """
        # Validate parameters
        if not isinstance(a, int) or not isinstance(b, int):
            raise ValueError("Keys 'a' and 'b' must be integers")
        
        if a < 1 or a > 25:
            raise ValueError("Key 'a' must be between 1 and 25")
        
        if b < 0 or b > 25:
            raise ValueError("Key 'b' must be between 0 and 25")
        
        if AffineCipher._gcd(a, 26) != 1:
            raise ValueError(
                f"Key 'a' ({a}) must be coprime with 26. Valid values: 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25"
            )
        
        # Find modular inverse of 'a'
        a_inverse = AffineCipher._mod_inverse(a, 26)
        if a_inverse is None:
            raise ValueError(f"Cannot decrypt: 'a' ({a}) is not coprime with 26")
        
        plaintext = []
        
        # Process each character
        for char in ciphertext:
            if char.isalpha():
                # Convert character to number (A=0, Z=25)
                char_num = ord(char.upper()) - ord('A')
                
                # Apply inverse affine transformation: D(x) = a_inverse * (x - b) mod 26
                decrypted_num = (a_inverse * (char_num - b)) % 26
                
                # Convert back to character, preserving case
                decrypted_char = chr(decrypted_num + ord('A'))
                plaintext.append(decrypted_char if char.isupper() else decrypted_char.lower())
            else:
                # Non-alphabetic characters pass through unchanged
                plaintext.append(char)
        
        return ''.join(plaintext)


# ============================================================================
# DES CIPHER IMPLEMENTATION
# ============================================================================

class DESCipher:
    """
    DES (Data Encryption Standard) Cipher - A symmetric block cipher.
    
    How it works:
    - Uses a 64-bit (8 character) key for encryption/decryption
    - Encrypts data in 64-bit blocks
    - Uses Feistel network structure with 16 rounds
    - Requires padding for data that's not a multiple of 8 bytes
    
    Important:
    - Key must be exactly 8 characters (64 bits)
    - Output is in hexadecimal format for display
    - DES is considered insecure by modern standards (use AES instead for real security)
    
    Example: 
    Key: "SECURITY" (8 characters)
    Plaintext: "HELLO WORLD"
    Ciphertext: Hexadecimal string
    """
    
    @staticmethod
    def encrypt(plaintext, key):
        """
        Encrypt plaintext using DES cipher.
        
        Args:
            plaintext (str): The text to encrypt
            key (str): The 8-character key for encryption
            
        Returns:
            str: The encrypted text in hexadecimal format
            
        Raises:
            ValueError: If key is not exactly 8 characters
        """
        # Validate key length
        if len(key) != 8:
            raise ValueError("DES key must be exactly 8 characters (64 bits)")
        
        # Convert key and plaintext to bytes
        key_bytes = key.encode('utf-8')
        plaintext_bytes = plaintext.encode('utf-8')
        
        # Create DES cipher object in ECB mode
        cipher = DES.new(key_bytes, DES.MODE_ECB)
        
        # Pad the plaintext to be a multiple of 8 bytes
        padded_plaintext = pad(plaintext_bytes, DES.block_size)
        
        # Encrypt the padded plaintext
        ciphertext_bytes = cipher.encrypt(padded_plaintext)
        
        # Convert to hexadecimal for display
        ciphertext_hex = binascii.hexlify(ciphertext_bytes).decode('utf-8')
        
        return ciphertext_hex
    
    @staticmethod
    def decrypt(ciphertext_hex, key):
        """
        Decrypt ciphertext using DES cipher.
        
        Args:
            ciphertext_hex (str): The hexadecimal encrypted text to decrypt
            key (str): The 8-character key for decryption
            
        Returns:
            str: The decrypted plaintext
            
        Raises:
            ValueError: If key is not exactly 8 characters or ciphertext is invalid
        """
        # Validate key length
        if len(key) != 8:
            raise ValueError("DES key must be exactly 8 characters (64 bits)")
        
        try:
            # Convert key to bytes
            key_bytes = key.encode('utf-8')
            
            # Convert hexadecimal ciphertext back to bytes
            ciphertext_bytes = binascii.unhexlify(ciphertext_hex)
            
            # Create DES cipher object in ECB mode
            cipher = DES.new(key_bytes, DES.MODE_ECB)
            
            # Decrypt the ciphertext
            padded_plaintext = cipher.decrypt(ciphertext_bytes)
            
            # Remove padding
            plaintext_bytes = unpad(padded_plaintext, DES.block_size)
            
            # Convert bytes back to string
            plaintext = plaintext_bytes.decode('utf-8')
            
            return plaintext
            
        except binascii.Error:
            raise ValueError("Invalid ciphertext format. Expected hexadecimal string.")
        except ValueError as e:
            if "Padding is incorrect" in str(e):
                raise ValueError("Decryption failed. Check if the key is correct.")
            raise
        except Exception as e:
            raise ValueError(f"Decryption failed: {str(e)}")


# ============================================================================
# BACON CIPHER IMPLEMENTATION
# ============================================================================

class BaconCipher:
    """
    Bacon Cipher - A steganographic cipher that hides messages in patterns.
    
    How it works:
    - Each letter is represented by a 5-bit binary pattern using 'A' and 'B'
    - A = AAAAA, B = AAAAB, C = AAABA, etc.
    - Uses two alphabets: original (26 letters) or simplified (I=J, U=V)
    - Traditionally hidden in typeface variations, but here we display directly
    
    Example:
    H = AABBB
    E = AABAA
    L = ABABA
    L = ABABA
    O = ABBBA
    
    "HELLO" → "AABBB AABAA ABABA ABABA ABBBA"
    
    Note: This is a **steganographic** cipher - meant to hide the existence
    of the message, not just its content. Traditionally, the A's and B's 
    would be hidden in formatting (bold/regular, uppercase/lowercase, etc.)
    """
    
    # Bacon's original alphabet (24 letters, I/J and U/V combined)
    BACON_ALPHABET_24 = {
        'A': 'AAAAA', 'B': 'AAAAB', 'C': 'AAABA', 'D': 'AAABB', 'E': 'AABAA',
        'F': 'AABAB', 'G': 'AABBA', 'H': 'AABBB', 'I': 'ABAAA', 'J': 'ABAAA',
        'K': 'ABAAB', 'L': 'ABABA', 'M': 'ABABB', 'N': 'ABBAA', 'O': 'ABBAB',
        'P': 'ABBBA', 'Q': 'ABBBB', 'R': 'BAAAA', 'S': 'BAAAB', 'T': 'BAABA',
        'U': 'BAABB', 'V': 'BAABB', 'W': 'BABAA', 'X': 'BABAB', 'Y': 'BABBA',
        'Z': 'BABBB'
    }
    
    # Modern 26-letter alphabet (each letter unique)
    BACON_ALPHABET_26 = {
        'A': 'AAAAA', 'B': 'AAAAB', 'C': 'AAABA', 'D': 'AAABB', 'E': 'AABAA',
        'F': 'AABAB', 'G': 'AABBA', 'H': 'AABBB', 'I': 'ABAAA', 'J': 'ABAAB',
        'K': 'ABABA', 'L': 'ABABB', 'M': 'ABBAA', 'N': 'ABBAB', 'O': 'ABBBA',
        'P': 'ABBBB', 'Q': 'BAAAA', 'R': 'BAAAB', 'S': 'BAABA', 'T': 'BAABB',
        'U': 'BABAA', 'V': 'BABAB', 'W': 'BABBA', 'X': 'BABBB', 'Y': 'BBAAA',
        'Z': 'BBAAB'
    }
    
    @staticmethod
    def encrypt(plaintext, use_26_letters=True):
        """
        Encrypt plaintext using Bacon cipher.
        
        Args:
            plaintext (str): The text to encrypt (only letters are encrypted)
            use_26_letters (bool): If True, use 26-letter alphabet; 
                                   if False, use 24-letter alphabet (I=J, U=V)
            
        Returns:
            str: The encrypted text as groups of 'A' and 'B' patterns
            
        Note:
            Non-alphabetic characters are ignored in encryption
        """
        # Choose alphabet
        alphabet = BaconCipher.BACON_ALPHABET_26 if use_26_letters else BaconCipher.BACON_ALPHABET_24
        
        encrypted_groups = []
        
        # Process each character
        for char in plaintext:
            if char.isalpha():
                # Convert to uppercase and encrypt
                bacon_code = alphabet.get(char.upper())
                if bacon_code:
                    encrypted_groups.append(bacon_code)
        
        # Join groups with spaces for readability
        return ' '.join(encrypted_groups)
    
    @staticmethod
    def decrypt(ciphertext, use_26_letters=True):
        """
        Decrypt Bacon cipher text.
        
        Args:
            ciphertext (str): The text to decrypt (should contain only A, B, and spaces)
            use_26_letters (bool): If True, use 26-letter alphabet; 
                                   if False, use 24-letter alphabet (I=J, U=V)
            
        Returns:
            str: The decrypted plaintext
            
        Raises:
            ValueError: If ciphertext contains invalid characters or patterns
        """
        # Choose alphabet
        alphabet = BaconCipher.BACON_ALPHABET_26 if use_26_letters else BaconCipher.BACON_ALPHABET_24
        
        # Create reverse mapping (pattern -> letter)
        reverse_alphabet = {v: k for k, v in alphabet.items()}
        
        # Remove spaces and validate input
        clean_cipher = ciphertext.replace(' ', '').replace('\n', '').replace('\r', '').upper()
        
        # Validate that only A and B are present
        if not all(c in 'AB' for c in clean_cipher):
            raise ValueError("Ciphertext must contain only 'A', 'B', and spaces")
        
        # Check if length is multiple of 5
        if len(clean_cipher) % 5 != 0:
            raise ValueError(
                f"Ciphertext length must be multiple of 5. Current length: {len(clean_cipher)}"
            )
        
        plaintext = []
        
        # Process in groups of 5
        for i in range(0, len(clean_cipher), 5):
            pattern = clean_cipher[i:i+5]
            
            # Look up the letter for this pattern
            letter = reverse_alphabet.get(pattern)
            
            if letter:
                plaintext.append(letter)
            else:
                raise ValueError(f"Invalid Bacon pattern: {pattern}")
        
        return ''.join(plaintext)
    
    @staticmethod
    def encrypt_hidden(plaintext, cover_text, use_26_letters=True):
        """
        Encrypt using steganography - hide message in cover text formatting.
        
        This is the REAL Bacon cipher - the A's and B's are hidden in the
        cover text by alternating between two formatting styles.
        
        Args:
            plaintext (str): Secret message to hide
            cover_text (str): Innocent-looking text to hide the message in
            use_26_letters (bool): Alphabet choice
            
        Returns:
            str: Cover text with hidden message (marked with lowercase/uppercase)
            
        Note:
            In real steganography, A='normal' and B='bold' (or similar).
            Here we use lowercase=A, uppercase=B for demonstration.
        """
        # Get the Bacon pattern
        bacon_pattern = BaconCipher.encrypt(plaintext, use_26_letters).replace(' ', '')
        
        # Remove non-alphabetic characters from cover text
        cover_letters = [c for c in cover_text if c.isalpha()]
        
        # Check if cover text is long enough
        if len(cover_letters) < len(bacon_pattern):
            raise ValueError(
                f"Cover text too short. Need at least {len(bacon_pattern)} letters, "
                f"but only have {len(cover_letters)}"
            )
        
        # Build the result
        result = []
        pattern_index = 0
        
        for char in cover_text:
            if char.isalpha() and pattern_index < len(bacon_pattern):
                # Apply formatting based on pattern
                if bacon_pattern[pattern_index] == 'A':
                    result.append(char.lower())  # A = lowercase
                else:  # 'B'
                    result.append(char.upper())  # B = uppercase
                pattern_index += 1
            else:
                # Keep non-alphabetic characters as-is
                result.append(char)
        
        return ''.join(result)
    
    @staticmethod
    def decrypt_hidden(cover_text_formatted):
        """
        Decrypt a steganographic Bacon cipher from formatted cover text.
        
        Args:
            cover_text_formatted (str): Text with hidden message in case formatting
            
        Returns:
            str: The hidden message
            
        Note:
            Assumes lowercase=A, uppercase=B
        """
        # Extract the pattern from case formatting
        pattern = []
        
        for char in cover_text_formatted:
            if char.isalpha():
                if char.islower():
                    pattern.append('A')
                else:
                    pattern.append('B')
        
        # Join pattern and decrypt
        bacon_cipher = ''.join(pattern)
        
        try:
            return BaconCipher.decrypt(bacon_cipher, use_26_letters=True)
        except ValueError:
            # Try 24-letter alphabet if 26 fails
            return BaconCipher.decrypt(bacon_cipher, use_26_letters=False)


# ============================================================================
# TKINTER GUI APPLICATION
# ============================================================================

class CryptoApp:
    """
    Main GUI application for classical cryptography algorithms.
    Provides a simple interface to encrypt and decrypt text.
    """
    
    def __init__(self, root):
        """Initialize the application"""
        self.root = root
        self.root.title("Classical Cryptography - Vigenère, Affine, DES & Bacon Cipher")
        self.root.geometry("700x750")
        self.root.resizable(False, False)
        
        # Simple color scheme
        self.bg_color = "#f5f5f5"
        self.root.configure(bg=self.bg_color)
        
        # Create all UI elements
        self.create_widgets()
        
        # Show Vigenère cipher by default
        self.cipher_var.set("vigenere")
        self.on_cipher_change()
    
    def create_widgets(self):
        """Create all GUI widgets"""
        # Title
        title_label = tk.Label(
            self.root,
            text="Classical Cryptography Algorithms",
            font=("Arial", 18, "bold"),
            bg=self.bg_color,
            fg="#333333"
        )
        title_label.pack(pady=20)
        
        # Cipher selection frame
        cipher_frame = tk.LabelFrame(
            self.root,
            text="Select Cipher Algorithm",
            font=("Arial", 11, "bold"),
            bg=self.bg_color,
            padx=20,
            pady=10
        )
        cipher_frame.pack(padx=20, pady=10, fill=tk.X)
        
        self.cipher_var = tk.StringVar()
        
        vigenere_radio = tk.Radiobutton(
            cipher_frame,
            text="Vigenère Cipher",
            variable=self.cipher_var,
            value="vigenere",
            font=("Arial", 10),
            bg=self.bg_color,
            command=self.on_cipher_change
        )
        vigenere_radio.pack(side=tk.LEFT, padx=20)
        
        affine_radio = tk.Radiobutton(
            cipher_frame,
            text="Affine Cipher",
            variable=self.cipher_var,
            value="affine",
            font=("Arial", 10),
            bg=self.bg_color,
            command=self.on_cipher_change
        )
        affine_radio.pack(side=tk.LEFT, padx=20)
        
        des_radio = tk.Radiobutton(
            cipher_frame,
            text="DES Cipher",
            variable=self.cipher_var,
            value="des",
            font=("Arial", 10),
            bg=self.bg_color,
            command=self.on_cipher_change
        )
        des_radio.pack(side=tk.LEFT, padx=20)
        
        bacon_radio = tk.Radiobutton(
            cipher_frame,
            text="Bacon Cipher",
            variable=self.cipher_var,
            value="bacon",
            font=("Arial", 10),
            bg=self.bg_color,
            command=self.on_cipher_change
        )
        bacon_radio.pack(side=tk.LEFT, padx=20)
        
        # Keys frame (will contain either Vigenère or Affine inputs)
        self.keys_frame = tk.LabelFrame(
            self.root,
            text="Cipher Keys",
            font=("Arial", 11, "bold"),
            bg=self.bg_color,
            padx=20,
            pady=10
        )
        self.keys_frame.pack(padx=20, pady=10, fill=tk.X)
        
        # Vigenère key widgets
        self.vigenere_widgets = {}
        self.create_vigenere_widgets()
        
        # Affine key widgets
        self.affine_widgets = {}
        self.create_affine_widgets()
        
        # DES key widgets
        self.des_widgets = {}
        self.create_des_widgets()
        
        # Bacon cipher widgets
        self.bacon_widgets = {}
        self.create_bacon_widgets()
        
        # Input text frame
        input_frame = tk.LabelFrame(
            self.root,
            text="Input Text",
            font=("Arial", 11, "bold"),
            bg=self.bg_color,
            padx=20,
            pady=10
        )
        input_frame.pack(padx=20, pady=10, fill=tk.BOTH, expand=True)
        
        self.input_text = tk.Text(
            input_frame,
            height=5,
            font=("Consolas", 10),
            wrap=tk.WORD
        )
        self.input_text.pack(fill=tk.BOTH, expand=True)
        
        # Output text frame
        output_frame = tk.LabelFrame(
            self.root,
            text="Output Text",
            font=("Arial", 11, "bold"),
            bg=self.bg_color,
            padx=20,
            pady=10
        )
        output_frame.pack(padx=20, pady=10, fill=tk.BOTH, expand=True)
        
        self.output_text = tk.Text(
            output_frame,
            height=5,
            font=("Consolas", 10),
            wrap=tk.WORD,
            state=tk.DISABLED,
            bg="#e8f5e9"
        )
        self.output_text.pack(fill=tk.BOTH, expand=True)
        
        # Buttons frame
        button_frame = tk.Frame(self.root, bg=self.bg_color)
        button_frame.pack(padx=20, pady=15)
        
        encrypt_btn = tk.Button(
            button_frame,
            text="Encrypt",
            font=("Arial", 11, "bold"),
            bg="#4CAF50",
            fg="white",
            width=12,
            command=self.encrypt_text
        )
        encrypt_btn.pack(side=tk.LEFT, padx=5)
        
        decrypt_btn = tk.Button(
            button_frame,
            text="Decrypt",
            font=("Arial", 11, "bold"),
            bg="#2196F3",
            fg="white",
            width=12,
            command=self.decrypt_text
        )
        decrypt_btn.pack(side=tk.LEFT, padx=5)
        
        clear_btn = tk.Button(
            button_frame,
            text="Clear All",
            font=("Arial", 11),
            bg="#757575",
            fg="white",
            width=12,
            command=self.clear_all
        )
        clear_btn.pack(side=tk.LEFT, padx=5)
    
    def create_vigenere_widgets(self):
        """Create Vigenère cipher key input widgets"""
        label = tk.Label(
            self.keys_frame,
            text="Keyword (letters only):",
            font=("Arial", 10),
            bg=self.bg_color
        )
        
        entry = tk.Entry(
            self.keys_frame,
            font=("Arial", 11),
            width=30
        )
        
        info = tk.Label(
            self.keys_frame,
            text="Example: SECRET",
            font=("Arial", 9),
            bg=self.bg_color,
            fg="#666666"
        )
        
        self.vigenere_widgets = {
            'label': label,
            'entry': entry,
            'info': info
        }
    
    def create_affine_widgets(self):
        """Create Affine cipher key input widgets"""
        # Container frame for both keys
        container = tk.Frame(self.keys_frame, bg=self.bg_color)
        
        # Key 'a'
        a_frame = tk.Frame(container, bg=self.bg_color)
        a_label = tk.Label(
            a_frame,
            text="Key 'a' (must be coprime with 26):",
            font=("Arial", 10),
            bg=self.bg_color
        )
        a_label.pack(anchor=tk.W)
        
        a_entry = tk.Entry(
            a_frame,
            font=("Arial", 11),
            width=10
        )
        a_entry.pack(anchor=tk.W, pady=(2, 0))
        
        a_info = tk.Label(
            a_frame,
            text="Valid: 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25",
            font=("Arial", 8),
            bg=self.bg_color,
            fg="#666666"
        )
        a_info.pack(anchor=tk.W)
        
        a_frame.pack(side=tk.LEFT, padx=(0, 40))
        
        # Key 'b'
        b_frame = tk.Frame(container, bg=self.bg_color)
        b_label = tk.Label(
            b_frame,
            text="Key 'b' (0-25):",
            font=("Arial", 10),
            bg=self.bg_color
        )
        b_label.pack(anchor=tk.W)
        
        b_entry = tk.Entry(
            b_frame,
            font=("Arial", 11),
            width=10
        )
        b_entry.pack(anchor=tk.W, pady=(2, 0))
        
        b_info = tk.Label(
            b_frame,
            text="Example: a=5, b=8",
            font=("Arial", 8),
            bg=self.bg_color,
            fg="#666666"
        )
        b_info.pack(anchor=tk.W)
        
        b_frame.pack(side=tk.LEFT)
        
        self.affine_widgets = {
            'container': container,
            'a_entry': a_entry,
            'b_entry': b_entry
        }
    
    def create_des_widgets(self):
        """Create DES cipher key input widgets"""
        label = tk.Label(
            self.keys_frame,
            text="Key (must be exactly 8 characters):",
            font=("Arial", 10),
            bg=self.bg_color
        )
        
        entry = tk.Entry(
            self.keys_frame,
            font=("Arial", 11),
            width=30,
            show=""
        )
        
        info = tk.Label(
            self.keys_frame,
            text="Example: SECURITY (exactly 8 chars) | Output in hexadecimal",
            font=("Arial", 9),
            bg=self.bg_color,
            fg="#666666"
        )
        
        self.des_widgets = {
            'label': label,
            'entry': entry,
            'info': info
        }
    
    def create_bacon_widgets(self):
        """Create Bacon cipher input widgets"""
        # Container frame
        container = tk.Frame(self.keys_frame, bg=self.bg_color)
        
        # Alphabet selection
        label = tk.Label(
            container,
            text="Alphabet Type:",
            font=("Arial", 10),
            bg=self.bg_color
        )
        label.pack(anchor=tk.W)
        
        # Checkbox variable
        self.bacon_26_var = tk.BooleanVar(value=True)
        
        checkbox_frame = tk.Frame(container, bg=self.bg_color)
        
        checkbox_26 = tk.Radiobutton(
            checkbox_frame,
            text="26 letters (modern)",
            variable=self.bacon_26_var,
            value=True,
            font=("Arial", 9),
            bg=self.bg_color
        )
        checkbox_26.pack(side=tk.LEFT, padx=(0, 20))
        
        checkbox_24 = tk.Radiobutton(
            checkbox_frame,
            text="24 letters (I=J, U=V)",
            variable=self.bacon_26_var,
            value=False,
            font=("Arial", 9),
            bg=self.bg_color
        )
        checkbox_24.pack(side=tk.LEFT)
        
        checkbox_frame.pack(anchor=tk.W, pady=(5, 10))
        
        info = tk.Label(
            container,
            text="Bacon cipher converts letters to 5-bit patterns (A/B). Output: AAAAA AAAAB AAABA...",
            font=("Arial", 9),
            bg=self.bg_color,
            fg="#666666"
        )
        info.pack(anchor=tk.W)
        
        self.bacon_widgets = {
            'container': container,
            '26_var': self.bacon_26_var
        }
    
    def on_cipher_change(self):
        """Handle cipher selection change"""
        # Hide all widgets first
        for widget in self.vigenere_widgets.values():
            widget.pack_forget()
        
        if 'container' in self.affine_widgets:
            self.affine_widgets['container'].pack_forget()
        
        for widget in self.des_widgets.values():
            widget.pack_forget()
        
        if 'container' in self.bacon_widgets:
            self.bacon_widgets['container'].pack_forget()
        
        # Show appropriate widgets
        if self.cipher_var.get() == "vigenere":
            self.vigenere_widgets['label'].pack(anchor=tk.W)
            self.vigenere_widgets['entry'].pack(anchor=tk.W, pady=(5, 2))
            self.vigenere_widgets['info'].pack(anchor=tk.W)
        elif self.cipher_var.get() == "affine":
            self.affine_widgets['container'].pack(anchor=tk.W)
        elif self.cipher_var.get() == "des":
            self.des_widgets['label'].pack(anchor=tk.W)
            self.des_widgets['entry'].pack(anchor=tk.W, pady=(5, 2))
            self.des_widgets['info'].pack(anchor=tk.W)
        else:  # Bacon
            self.bacon_widgets['container'].pack(anchor=tk.W)
    
    def get_input_text(self):
        """Get text from input field"""
        return self.input_text.get("1.0", tk.END).strip()
    
    def set_output_text(self, text):
        """Set text in output field"""
        self.output_text.config(state=tk.NORMAL)
        self.output_text.delete("1.0", tk.END)
        self.output_text.insert("1.0", text)
        self.output_text.config(state=tk.DISABLED)
    
    def encrypt_text(self):
        """Handle encryption button click"""
        input_text = self.get_input_text()
        
        if not input_text:
            messagebox.showwarning("Input Error", "Please enter text to encrypt")
            return
        
        try:
            if self.cipher_var.get() == "vigenere":
                keyword = self.vigenere_widgets['entry'].get().strip()
                if not keyword:
                    messagebox.showwarning("Key Error", "Please enter a keyword")
                    return
                result = VigenereCipher.encrypt(input_text, keyword)
            elif self.cipher_var.get() == "affine":
                a_str = self.affine_widgets['a_entry'].get().strip()
                b_str = self.affine_widgets['b_entry'].get().strip()
                
                if not a_str or not b_str:
                    messagebox.showwarning("Key Error", "Please enter both keys 'a' and 'b'")
                    return
                
                try:
                    a = int(a_str)
                    b = int(b_str)
                except ValueError:
                    messagebox.showerror("Key Error", "Keys must be integers")
                    return
                
                result = AffineCipher.encrypt(input_text, a, b)
            else:  # DES
                key = self.des_widgets['entry'].get()
                if not key:
                    messagebox.showwarning("Key Error", "Please enter a DES key")
                    return
                result = DESCipher.encrypt(input_text, key)
            
            # Handle Bacon cipher separately (no separate key needed)
            if self.cipher_var.get() == "bacon":
                use_26 = self.bacon_widgets['26_var'].get()
                result = BaconCipher.encrypt(input_text, use_26_letters=use_26)
            
            self.set_output_text(result)
            
        except ValueError as e:
            messagebox.showerror("Encryption Error", str(e))
        except Exception as e:
            messagebox.showerror("Error", f"An error occurred: {str(e)}")
    
    def decrypt_text(self):
        """Handle decryption button click"""
        input_text = self.get_input_text()
        
        if not input_text:
            messagebox.showwarning("Input Error", "Please enter text to decrypt")
            return
        
        try:
            if self.cipher_var.get() == "vigenere":
                keyword = self.vigenere_widgets['entry'].get().strip()
                if not keyword:
                    messagebox.showwarning("Key Error", "Please enter a keyword")
                    return
                result = VigenereCipher.decrypt(input_text, keyword)
            elif self.cipher_var.get() == "affine":
                a_str = self.affine_widgets['a_entry'].get().strip()
                b_str = self.affine_widgets['b_entry'].get().strip()
                
                if not a_str or not b_str:
                    messagebox.showwarning("Key Error", "Please enter both keys 'a' and 'b'")
                    return
                
                try:
                    a = int(a_str)
                    b = int(b_str)
                except ValueError:
                    messagebox.showerror("Key Error", "Keys must be integers")
                    return
                
                result = AffineCipher.decrypt(input_text, a, b)
            else:  # DES
                key = self.des_widgets['entry'].get()
                if not key:
                    messagebox.showwarning("Key Error", "Please enter a DES key")
                    return
                result = DESCipher.decrypt(input_text, key)
            
            # Handle Bacon cipher separately
            if self.cipher_var.get() == "bacon":
                use_26 = self.bacon_widgets['26_var'].get()
                result = BaconCipher.decrypt(input_text, use_26_letters=use_26)
            
            self.set_output_text(result)
            
        except ValueError as e:
            messagebox.showerror("Decryption Error", str(e))
        except Exception as e:
            messagebox.showerror("Error", f"An error occurred: {str(e)}")
    
    def clear_all(self):
        """Clear all input and output fields"""
        self.input_text.delete("1.0", tk.END)
        self.output_text.config(state=tk.NORMAL)
        self.output_text.delete("1.0", tk.END)
        self.output_text.config(state=tk.DISABLED)
        
        # Clear Vigenère key
        self.vigenere_widgets['entry'].delete(0, tk.END)
        
        # Clear Affine keys
        self.affine_widgets['a_entry'].delete(0, tk.END)
        self.affine_widgets['b_entry'].delete(0, tk.END)
        
        # Clear DES key
        self.des_widgets['entry'].delete(0, tk.END)


# ============================================================================
# MAIN APPLICATION ENTRY POINT
# ============================================================================

def main():
    """Launch the application"""
    root = tk.Tk()
    app = CryptoApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
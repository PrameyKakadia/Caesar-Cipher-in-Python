"""
Caesar Cipher Cryptographic System
====================================
Project Author : Pramey Kakadia
Institution    : Drs. Kiran & Pallvi Patel Global University, Vadodara
Course         : Cryptographic Analysis
Purpose        : Demonstrate Caesar Cipher mechanics and identify
                 vulnerabilities via brute-force and frequency analysis.
"""

import string
import logging
import sys
from collections import Counter

# ──────────────────────────────────────────────
#  Logging Configuration
# ──────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("execution_log.txt", mode="w"),
    ],
)
logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────
#  Core Cipher Functions
# ──────────────────────────────────────────────

def encrypt(plaintext: str, shift: int) -> str:
    """Encrypt plaintext using Caesar Cipher with a given shift."""
    logger.info("Encrypting message with shift=%d", shift)
    shift = shift % 26
    ciphertext = []
    for char in plaintext:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            encrypted_char = chr((ord(char) - base + shift) % 26 + base)
            ciphertext.append(encrypted_char)
        else:
            ciphertext.append(char)
    result = "".join(ciphertext)
    logger.info("Plaintext : %s", plaintext)
    logger.info("Ciphertext: %s", result)
    return result


def decrypt(ciphertext: str, shift: int) -> str:
    """Decrypt ciphertext using Caesar Cipher with a given shift."""
    logger.info("Decrypting ciphertext with shift=%d", shift)
    result = encrypt(ciphertext, -shift)
    logger.info("Recovered Plaintext: %s", result)
    return result


# ──────────────────────────────────────────────
#  Vulnerability Analysis: Brute-Force Attack
# ──────────────────────────────────────────────

def brute_force_attack(ciphertext: str) -> dict:
    """
    Brute-force all 25 possible shifts.
    Returns a dict of {shift: decrypted_text}.

    VULNERABILITY: Only 25 possible keys — trivially exhausted.
    """
    logger.warning("[VULNERABILITY] Brute-force attack initiated on ciphertext.")
    results = {}
    for shift in range(1, 26):
        candidate = encrypt(ciphertext, -shift)
        results[shift] = candidate
        logger.debug("  Shift %2d → %s", shift, candidate)
    logger.warning("[VULNERABILITY] All 25 shifts tested. Key space exhausted.")
    return results


# ──────────────────────────────────────────────
#  Vulnerability Analysis: Frequency Analysis
# ──────────────────────────────────────────────

# English letter frequencies (most → least common)
ENGLISH_FREQ_ORDER = "ETAOINSHRDLCUMWFGYPBVKJXQZ"


def frequency_analysis(ciphertext: str) -> int:
    """
    Estimate the shift using letter frequency analysis.
    The most frequent letter in ciphertext is assumed to correspond to 'E'.

    VULNERABILITY: Monoalphabetic substitution preserves statistical patterns.
    """
    logger.warning("[VULNERABILITY] Frequency analysis attack initiated.")
    letters = [c.upper() for c in ciphertext if c.isalpha()]
    if not letters:
        logger.error("No alphabetic characters found in ciphertext.")
        return 0

    freq = Counter(letters)
    most_common_char = freq.most_common(1)[0][0]
    logger.info("Most frequent ciphertext letter: '%s'", most_common_char)

    # 'E' is the most common letter in English (ord 4)
    estimated_shift = (ord(most_common_char) - ord('E')) % 26
    logger.warning(
        "[VULNERABILITY] Estimated shift via frequency analysis: %d", estimated_shift
    )
    recovered = encrypt(ciphertext, -estimated_shift)
    logger.info("Frequency-analysis recovered text: %s", recovered)
    return estimated_shift


# ──────────────────────────────────────────────
#  Interactive CLI
# ──────────────────────────────────────────────

MENU = """
╔══════════════════════════════════════════════╗
║      Caesar Cipher Cryptographic System      ║
║            Vulnerability Analysis            ║
╚══════════════════════════════════════════════╝

  [1] Encrypt a message
  [2] Decrypt a message
  [3] Brute-Force Attack (vulnerability demo)
  [4] Frequency Analysis Attack (vulnerability demo)
  [5] Run Full Demo
  [0] Exit
"""


def run_full_demo():
    """Demonstrate the full encrypt → attack pipeline."""
    print("\n" + "=" * 55)
    print("  FULL DEMO: Encrypt → Brute-Force → Frequency Analysis")
    print("=" * 55)

    plaintext = "The quick brown fox jumps over the lazy dog"
    shift = 13  # ROT13 as a classic example
    print(f"\n[+] Original Message : {plaintext}")
    print(f"[+] Shift Key        : {shift}")

    ciphertext = encrypt(plaintext, shift)
    print(f"[+] Encrypted        : {ciphertext}")

    print("\n--- Brute-Force Results (first 5 candidates) ---")
    bf_results = brute_force_attack(ciphertext)
    for s, text in list(bf_results.items())[:5]:
        marker = " ← CORRECT" if s == shift else ""
        print(f"  Shift {s:2d}: {text}{marker}")
    print("  ... (25 total combinations tested)")

    print("\n--- Frequency Analysis ---")
    est_shift = frequency_analysis(ciphertext)
    recovered = decrypt(ciphertext, est_shift)
    print(f"  Estimated Shift : {est_shift}")
    print(f"  Recovered Text  : {recovered}")

    print("\n[!] SECURITY FINDING: Caesar Cipher is completely broken by both")
    print("    brute-force (key space = 25) and frequency analysis.")
    print("    DO NOT use for any real-world security purpose.\n")


def main():
    while True:
        print(MENU)
        choice = input("Enter choice: ").strip()

        if choice == "1":
            msg = input("Enter plaintext : ")
            try:
                shift = int(input("Enter shift (1-25): "))
            except ValueError:
                print("[!] Invalid shift. Using shift=3.")
                shift = 3
            result = encrypt(msg, shift)
            print(f"\n[+] Ciphertext: {result}\n")

        elif choice == "2":
            msg = input("Enter ciphertext : ")
            try:
                shift = int(input("Enter shift (1-25): "))
            except ValueError:
                print("[!] Invalid shift. Using shift=3.")
                shift = 3
            result = decrypt(msg, shift)
            print(f"\n[+] Plaintext : {result}\n")

        elif choice == "3":
            msg = input("Enter ciphertext to brute-force: ")
            results = brute_force_attack(msg)
            print("\n[+] All Brute-Force Candidates:")
            for s, text in results.items():
                print(f"  Shift {s:2d}: {text}")

        elif choice == "4":
            msg = input("Enter ciphertext for frequency analysis: ")
            est = frequency_analysis(msg)
            recovered = decrypt(msg, est)
            print(f"\n[+] Estimated Shift: {est}")
            print(f"[+] Recovered Text : {recovered}\n")

        elif choice == "5":
            run_full_demo()

        elif choice == "0":
            print("\n[*] Exiting. Logs saved to execution_log.txt\n")
            logger.info("Session terminated by user.")
            break

        else:
            print("[!] Invalid choice. Try again.")


if __name__ == "__main__":
    main()

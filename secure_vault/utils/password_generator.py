"""
Secure password generator for creating strong passwords.
Generates passwords with configurable length and character requirements.
"""

import secrets
import string
import logging
from typing import Optional

logger = logging.getLogger(__name__)


class PasswordGenerator:
    """
    Generates cryptographically secure passwords with specified requirements.
    """

    # Character sets
    LOWERCASE = string.ascii_lowercase
    UPPERCASE = string.ascii_uppercase
    DIGITS = string.digits
    SPECIAL = "!@#$%^&*()_+-=[]{}|;:,.<>?"

    def __init__(self):
        """Initialize the password generator."""
        pass

    @staticmethod
    def generate(
        length: int = 16,
        include_uppercase: bool = True,
        include_lowercase: bool = True,
        include_digits: bool = True,
        include_special: bool = True,
        exclude_ambiguous: bool = False
    ) -> str:
        """
        Generate a secure random password.

        Args:
            length: Password length (minimum 10)
            include_uppercase: Include uppercase letters (A-Z)
            include_lowercase: Include lowercase letters (a-z)
            include_digits: Include digits (0-9)
            include_special: Include special characters
            exclude_ambiguous: Exclude ambiguous characters (0, O, l, 1, etc)

        Returns:
            Randomly generated password meeting all requirements

        Raises:
            ValueError: If parameters are invalid
        """
        if length < 10:
            raise ValueError("Password length must be at least 10 characters")

        if not any([include_uppercase, include_lowercase, include_digits, include_special]):
            raise ValueError("At least one character type must be included")

        # Build character pool
        char_pool = ""
        required_chars = []

        if include_uppercase:
            uppercase_pool = PasswordGenerator.UPPERCASE
            if exclude_ambiguous:
                uppercase_pool = uppercase_pool.replace("O", "").replace("I", "")
            char_pool += uppercase_pool
            required_chars.append(secrets.choice(uppercase_pool))

        if include_lowercase:
            lowercase_pool = PasswordGenerator.LOWERCASE
            if exclude_ambiguous:
                lowercase_pool = lowercase_pool.replace("l", "").replace("o", "")
            char_pool += lowercase_pool
            required_chars.append(secrets.choice(lowercase_pool))

        if include_digits:
            digits_pool = PasswordGenerator.DIGITS
            if exclude_ambiguous:
                digits_pool = digits_pool.replace("0", "").replace("1", "")
            char_pool += digits_pool
            required_chars.append(secrets.choice(digits_pool))

        if include_special:
            special_pool = PasswordGenerator.SPECIAL
            char_pool += special_pool
            required_chars.append(secrets.choice(special_pool))

        # Generate remaining characters
        remaining_length = length - len(required_chars)
        remaining_chars = [secrets.choice(char_pool) for _ in range(remaining_length)]

        # Combine and shuffle
        password_chars = required_chars + remaining_chars
        secrets.SystemRandom().shuffle(password_chars)

        password = "".join(password_chars)
        logger.info(f"Generated password of {length} characters")

        return password

    @staticmethod
    def generate_memorable(
        num_words: int = 3,
        separator: str = "-",
        capitalize: bool = True,
        add_number: bool = True,
        add_special: bool = True
    ) -> str:
        """
        Generate a memorable password using word combinations.

        Args:
            num_words: Number of words to combine (2-4)
            separator: Character to separate words
            capitalize: Capitalize first letter of each word
            add_number: Add a random number at the end
            add_special: Add a random special character

        Returns:
            Memorable password meeting complexity requirements

        Raises:
            ValueError: If parameters are invalid
        """
        if num_words < 2 or num_words > 4:
            raise ValueError("Number of words must be between 2 and 4")

        # Common word lists for memorable passwords
        word_lists = {
            "adjectives": ["swift", "bold", "bright", "strong", "quick", "wise", "calm", "keen"],
            "nouns": ["tiger", "phoenix", "eagle", "dragon", "wolf", "bear", "lion", "shark"],
            "verbs": ["climb", "jump", "dance", "sprint", "glide", "soar", "rush", "surge"]
        }

        words = []
        for i in range(num_words):
            category = ["adjectives", "nouns", "verbs"][i % 3]
            word = secrets.choice(word_lists[category])
            if capitalize:
                word = word.capitalize()
            words.append(word)

        password = separator.join(words)

        if add_number:
            password += str(secrets.randbelow(100))

        if add_special:
            password += secrets.choice(PasswordGenerator.SPECIAL)

        logger.info(f"Generated memorable password: {num_words} words + number + special")

        return password

    @staticmethod
    def validate_password_strength(password: str) -> dict:
        """
        Validate password strength and return requirements met.

        Args:
            password: Password to validate

        Returns:
            Dictionary with strength analysis
        """
        analysis = {
            "length": len(password),
            "has_uppercase": any(c.isupper() for c in password),
            "has_lowercase": any(c.islower() for c in password),
            "has_digits": any(c.isdigit() for c in password),
            "has_special": any(c in PasswordGenerator.SPECIAL for c in password),
            "meets_minimum_length": len(password) >= 10,
            "meets_complexity": False
        }

        # Check complexity: at least 10 chars + 3 of 4 character types
        char_types = sum([
            analysis["has_uppercase"],
            analysis["has_lowercase"],
            analysis["has_digits"],
            analysis["has_special"]
        ])

        analysis["meets_complexity"] = (
            analysis["meets_minimum_length"] and
            char_types >= 3
        )

        # Calculate strength score
        strength_score = 0
        if analysis["meets_minimum_length"]:
            strength_score += 2
        if len(password) >= 16:
            strength_score += 1
        if analysis["has_uppercase"]:
            strength_score += 1
        if analysis["has_lowercase"]:
            strength_score += 1
        if analysis["has_digits"]:
            strength_score += 1
        if analysis["has_special"]:
            strength_score += 1

        if strength_score >= 6:
            analysis["strength"] = "Strong"
        elif strength_score >= 4:
            analysis["strength"] = "Medium"
        else:
            analysis["strength"] = "Weak"

        return analysis

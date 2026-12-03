# PassGuard — Password Strength Analyzer

A client-side password-strength education tool. It evaluates a password locally in the browser and displays a heuristic score, pattern warnings, and generated password suggestions.

## Features

- Real-time password analysis.
- Length and character-class checks.
- Detection of selected keyboard walks, sequences, repeated characters, and predictable substitutions.
- Comparison against a small built-in list of common passwords.
- Heuristic score, estimated entropy, and illustrative crack-time estimate.
- Password suggestions generated locally in the browser.
- No password submission to a backend service.

## Run locally

No package installation is required.

1. Clone the repository:

   ```bash
   git clone https://github.com/srijay-2312/Password-Strength-Analyser.git
   cd Password-Strength-Analyser
   ```

2. Open `index.html` in a modern browser. For clipboard and browser API consistency, you can also serve the folder locally:

   ```bash
   python -m http.server 5500
   ```

   Then open `http://localhost:5500`.

## Project structure

```text
Password-Strength-Analyser/
├── index.html
├── styles.css
└── analyzer.js
```

## How the score works

The current heuristic score considers:

- Password length.
- Presence of uppercase, lowercase, numeric, and special characters.
- Selected predictable patterns.
- Whether the exact password matches an entry in the built-in common-password list.
- A theoretical character-set entropy estimate.

The displayed crack-time value assumes a fixed rate of (10^{10}) guesses per second. It is an illustration based on the app's simplified entropy estimate, not a prediction of how long a real attacker would need.

## Important limitations

- The built-in list is a small local common-password list. **The app does not query Have I Been Pwned or any live breach database.**
- Pattern detection is heuristic and cannot identify every weak or reused password.
- Entropy is estimated from the character classes present; it does not measure the actual randomness of a human-chosen password.
- Crack-time estimates vary greatly with the attack method, hashing algorithm, hardware, and rate limits.
- A high score does not guarantee that a password is safe. Use a unique password for every account and prefer a reputable password manager and multi-factor authentication.
- Never enter a real password into a tool unless you have reviewed and trust its code.

## License

No license file is currently included. Contact the repository owner before reusing or redistributing this project.

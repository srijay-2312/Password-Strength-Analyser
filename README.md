# 🔐 PassGuard — Password Strength Analyzer

A modern, client-side **Password Strength Analyzer** that evaluates your passwords in real-time based on length, character variety, and pattern recognition — all without sending any data to a server.

## ✨ Features

- ⚡ **Real-time analysis** as you type
- 🧠 **Pattern detection** — flags dictionary words, keyboard walks, repeated characters, and common sequences
- 📊 **Strength scoring** with visual progress bar (Weak → Moderate → Strong → Very Strong)
- 💡 **Actionable feedback** — specific suggestions to improve your password
- 🔒 **100% client-side** — your password never leaves your browser
- 🎨 **Stunning dark UI** with smooth animations

## 🚀 Getting Started

No installation required! Simply open `index.html` in your browser.

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/password-strength-analyser.git

# Open in browser
open index.html
```

## 📁 Project Structure

```
Password Strength Analyser/
├── index.html      # Main HTML structure
├── styles.css      # All styling & animations
└── analyzer.js     # Core password analysis logic
```

## 🛡️ How It Works

The analyzer checks passwords against multiple criteria:

| Criterion | Points |
|-----------|--------|
| Length ≥ 8 | ✅ |
| Uppercase letters | ✅ |
| Lowercase letters | ✅ |
| Numbers | ✅ |
| Special characters | ✅ |
| No common patterns | ✅ |

## 🌐 Live Demo

Open `index.html` directly in your browser — no server needed!

## 📄 License

MIT License — feel free to use and modify.

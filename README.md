# Vault: setup guide

A small password-notes app that works offline. Your father installs it once from a website and opens it from a Home Screen icon. His notes are encrypted and stay on his iPhone; they are never sent anywhere.

## Files

| File | What it is |
|---|---|
| `index.html` | The screens |
| `app.js` | All app logic: encryption, notes, auto-lock, backup |
| `styles.css` | Look and feel (light and dark mode) |
| `sw.js` | Keeps a copy of the app on the phone so it works offline |
| `manifest.webmanifest`, `icons/` | App name and Home Screen icon |

---

## 1. Try it on your PC (optional)

In PowerShell, from the folder that contains the `vault` folder:

```powershell
python -m http.server 8765 --directory vault
```

Open http://localhost:8765 in Chrome or Edge. Notes you create on the PC stay on the PC. They are completely separate from the phone.

## 2. Put it online for free (GitHub Pages, about 10 minutes)

1. Create a free account at https://github.com and **turn on two-factor authentication**
   (Settings → Password and authentication). This matters: whoever controls this account controls the app's code.
2. Click **+ → New repository**. Give it any name, e.g. `vault`. Choose **Public** (free GitHub Pages requires it; only the code is public, never the notes). Click **Create repository**.
3. Click **uploading an existing file**. Drag in **the contents** of the `vault` folder: `index.html`, `app.js`, `styles.css`, `sw.js`, `manifest.webmanifest`, `README.md` and the `icons` folder. Click **Commit changes**.
4. Go to **Settings → Pages**. Under *Build and deployment*, choose **Deploy from a branch**, branch **main**, folder **/ (root)**, and click **Save**.
5. After about a minute, the page shows your address, e.g. `https://yourname.github.io/vault/`.

Cloudflare Pages or Netlify also work: upload the same folder with their drag-and-drop deploy.

## 3. Install on your father's iPhone

1. Open the address in **Safari** (not Chrome; only Safari can add web apps on iPhone).
2. Tap **Share** (the square with an arrow) → **Add to Home Screen** → **Add**.
3. Open **Vault from the new icon** and create the master password.

> **Important:** always open Vault from the Home Screen icon. If he opens the address in Safari again, Safari has its own separate, empty storage, so the notes will seem to be missing. (A yellow banner reminds him when he's in Safari.)

## 4. Using it

- **+ New note**: title (e.g. "Credit card"), secret (PIN, password, number) and an optional description.
- **Show**: shows the secret in large letters for reading off the screen.
- **Copy**: copies the secret and tries to clear the clipboard after 1 minute.
- **Lock**: locks immediately. It also locks by itself after **5 minutes without use**, or **30 seconds after leaving the app** (so he can copy a password, paste it in another app and come back).

## 5. Backups (please set this up)

If the phone is lost, broken or reset, or if iOS ever clears the app's data, the notes are gone unless there's a backup.

- **Settings → Export backup** → save it to iCloud Drive (Files) or send it to yourself.
- The backup file is encrypted. It opens only with the master password that was in use **when it was made**.
- **Settings → Restore from backup** replaces the notes on the phone with the backup's notes.
- Make a new backup after adding notes or changing the master password.

## 6. Updating the app

Change the files and upload them to the GitHub repository again. The phone gets the new version the next time Vault is opened with internet. If something looks stuck, close Vault fully and reopen it.

Notes are stored separately from the app code, so updating never touches them. Still, make a backup before big changes.

---

## Security notes (honest version)

**What protects the notes**
- The master password is never stored. It's stretched with PBKDF2-SHA256 (600,000 rounds, random salt) into an AES-256-GCM key.
- All notes are saved as one encrypted record on the phone. A wrong password simply can't decrypt it.
- Nothing leaves the phone. The page's security policy blocks it from sending data anywhere except its own address.

**Limits to know about**
- **Forgotten master password = notes gone.** No one can recover them.
- **Hosting account = app code.** Someone who took over the GitHub account could upload code that steals the password the next time the app is opened. Use 2FA and a strong password on that account.
- **Clipboard clearing is best effort.** iOS may block the automatic clear if Vault isn't on screen at that moment. For very sensitive values, use **Show** instead of **Copy**.
- **Weak master password = weak protection** if someone copies the encrypted data or a backup. Use a long passphrase, e.g. four random words.
- This is a personal project, not an audited product like the iPhone's built-in Passwords app.

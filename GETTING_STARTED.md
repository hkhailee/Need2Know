# Getting started with Need2Know

This guide takes you from nothing to Claude reading your files through
Need2Know, with private values hidden. Plan for about 15 minutes, most of it
spent waiting for downloads the first time.

## 1. Check what you need

- **Python 3.10 or newer.** Check with `python3 --version` (on Windows,
  `py --version`).
- **Git**, to download the code.
- **About 2 GB of free disk space**, mostly for PyTorch and the GLiNER model.
- **An internet connection for the first run.** The GLiNER model downloads
  from Hugging Face the first time the server starts. After that it runs
  offline.
- **Claude Code or Claude Desktop**, whichever one you want to connect.

## 2. Download the code

```bash
git clone https://github.com/hkhailee/Need2Know.git
cd Need2Know
```

## 3. Create a virtual environment

A virtual environment keeps Need2Know's packages separate from the rest of
your system.

macOS / Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Windows (PowerShell):

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

Your prompt should now start with `(.venv)`. Run the activate line again
whenever you open a new terminal to work on Need2Know.

## 4. Install Need2Know

First install PyTorch. The CPU-only build is much smaller and is all you need:

```bash
pip install torch --index-url https://download.pytorch.org/whl/cpu
```

(On a Mac, use plain `pip install torch` instead.)

Then install Need2Know with GLiNER and the test tools:

```bash
pip install -e '.[ner,dev]'
```

On Windows PowerShell, use double quotes: `pip install -e ".[ner,dev]"`.

## 5. Run the tests

```bash
pytest
```

You should see `31 passed`. The tests use a stand-in for GLiNER, so this
checks the server itself, not the model.

## 6. Check that the real model works

This step downloads GLiNER (a few hundred MB) and runs it once on sample
text:

```bash
python scripts/check_ner.py
```

This works the same in macOS, Linux and Windows terminals. You should see
something like:

```
NER model: on
Before: Jane Doe from Globex (jane@globex.com) runs Project Falcon in Berlin.
After:  [PERSON] from [ORGANIZATION] ([EMAIL]) runs [CODENAME] in [LOCATION].
```

If a name or company comes through unchanged, see
[Troubleshooting](#troubleshooting).

## 7. List your own private terms (optional)

GLiNER catches most names, but it can't know your internal codenames or which
company names are clients. Make a terms file outside the repo so it is never
committed:

macOS / Linux:

```bash
mkdir -p ~/.need2know
cp terms.example.txt ~/.need2know/terms.txt
```

Windows (PowerShell):

```powershell
New-Item -ItemType Directory -Force "$HOME\.need2know"
Copy-Item terms.example.txt "$HOME\.need2know\terms.txt"
```

Edit `~/.need2know/terms.txt` and put one term per line, with an optional
label:

```
Project Falcon | CODENAME
Acme Holdings  | CLIENT
Bluebird
```

Unlabelled terms show up as `[TERM_1]`, `[TERM_2]` and so on.

## 8. Choose the folder Claude may use

Need2Know only reads and writes inside one folder, its *root*. Pick the folder
with the files you want Claude to work on, for example `~/work`. Claude can't
reach anything outside it through Need2Know.

Don't pick your home folder, a folder with `.env` or credential files, or a
git repository you care about. Claude can change any file under the root. See
[Limitations](README.md#limitations) for what Need2Know does not protect
against.

## 9. Find the full path to the server

Claude starts the server itself, so it needs the full path to the program
inside your virtual environment:

macOS / Linux:

```bash
echo "$(pwd)/.venv/bin/need2know"
```

Windows:

```powershell
"$(Get-Location)\.venv\Scripts\need2know.exe"
```

Copy that path for the next step.

## 10. Connect it to Claude

### Claude Code

Run this once, replacing the paths with yours:

```bash
claude mcp add need2know \
  --env NEED2KNOW_ROOT=$HOME/work \
  --env NEED2KNOW_TERMS_FILE=$HOME/.need2know/terms.txt \
  -- /full/path/to/Need2Know/.venv/bin/need2know
```

On Windows, run it in **Command Prompt (cmd)**, not PowerShell, which can
mangle the arguments. Put it on one line and use your own paths:

```bat
claude mcp add need2know --env NEED2KNOW_ROOT=C:\Users\you\work --env NEED2KNOW_TERMS_FILE=C:\Users\you\.need2know\terms.txt -- C:\full\path\to\Need2Know\.venv\Scripts\need2know.exe
```

Check it is connected with `claude mcp list`.

### Claude Desktop

Open the config file:

- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`

Add Need2Know under `mcpServers`, using your own paths. On Windows, write each
backslash in a path twice, for example
`"C:\\Users\\you\\work"`.

```json
{
  "mcpServers": {
    "need2know": {
      "command": "/full/path/to/Need2Know/.venv/bin/need2know",
      "env": {
        "NEED2KNOW_ROOT": "/Users/you/work",
        "NEED2KNOW_TERMS_FILE": "/Users/you/.need2know/terms.txt"
      }
    }
  }
}
```

Quit Claude Desktop completely and open it again. Need2Know should appear in
the list of connected tools.

## 11. Try it

Put a file with some made-up private details in your root folder, for example
`test.txt`:

```
Meeting with Jane Doe (jane@example.com) about Project Falcon.
```

Then ask Claude:

> Use need2know to read test.txt and write a one-line summary to summary.txt.

What should happen:

1. Claude sees `Meeting with [PERSON_1] ([EMAIL_1]) about [CODENAME_1].`
2. Claude writes something like `[PERSON_1] discussed [CODENAME_1].`
3. `summary.txt` on your disk says `Jane Doe discussed Project Falcon.`

Ask Claude to call `privacy_status` to see how many values are hidden. It
shows counts only, never the values.

## 12. Keep Claude on the private path

Need2Know only protects files Claude reads *through it*. Don't also give
Claude a filesystem server, shell access, or file uploads for the same folder,
or it could read the originals another way. In Claude Code, it's safest to
run Claude from a folder outside your root.

## Fixing mistakes

- **Something private got through:** tell Claude, for example "Bluebird is a
  codename, report it." Claude calls `report_missed_redaction`, and it's
  hidden for the rest of the conversation. To hide it in every future
  conversation, add it to your terms file.
- **Something harmless was hidden:** tell Claude, for example "[LOCATION_2]
  isn't private." Claude calls `report_wrong_redaction`, and it won't be
  hidden in later reads.

Both are logged to `~/.need2know/corrections.jsonl` for improving the model
later. The log never contains the values themselves.

## Troubleshooting

**"GLiNER is not installed"** when the server starts: activate the virtual
environment and rerun step 4. If you really want to run without name
detection, set `NEED2KNOW_NER=off`. Emails, keys and your custom terms are
still hidden, but names, companies and places are not.

**"requires the protobuf library" or "Error parsing line ... spm.model"**
when the model loads: the tokenizer packages are missing. Run
`pip install sentencepiece protobuf` (or rerun step 4 after `git pull`).

**The model download fails:** check your internet connection and that
`huggingface.co` isn't blocked. Once it has downloaded, it's cached and later
starts work offline.

**Names are missed or harmless words are hidden:** GLiNER's confidence cutoff
is `NEED2KNOW_GLINER_THRESHOLD` (default `0.5`). Lower it, for example to
`0.4`, to catch more. Raise it to hide less. Add it as another `--env` (Claude
Code) or `env` entry (Claude Desktop).

**"Unknown placeholders… may have expired"** when Claude writes: placeholders
last for an hour without use (`NEED2KNOW_MAPPING_TTL`, in seconds), or until
Claude restarts the server. Ask Claude to read the file again, then retry.

**"That path is outside the folder this server may use":** the file isn't
inside `NEED2KNOW_ROOT`. Move it there, or point the root at a folder that
contains it.

**Claude doesn't list the need2know tools:** make sure the `command` path
from step 9 is correct and the file exists, then restart Claude. Running the
same path by hand in a terminal should print a short startup banner and then
wait. Press Ctrl+C to stop it.

For every setting, see the [README](README.md#settings).

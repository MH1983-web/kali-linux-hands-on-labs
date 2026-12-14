#!/usr/bin/env python3
"""Check course structure, relative document links and accidental secret patterns."""
from pathlib import Path
import ast
import re
import sys

ROOT = Path(__file__).resolve().parent
REQUIRED = {
    'docs/NETWORK.md': ['Nmap', 'RustScan', 'Wireshark and TShark', 'tcpdump', 'Scapy'],
    'docs/WEB.md': ['curl', 'ffuf', 'Katana', 'Nuclei', 'SQLmap', 'Burp Suite Community', 'Dalfox'],
    'docs/OFFLINE.md': ['qsreplace', 'John the Ripper', 'YARA', 'ExifTool', 'jq', 'OpenSSL'],
}
FILES = ['README.md', 'LABS.md', 'ANSWERS.md', 'LICENSE', 'REPORT-TEMPLATE.md',
         'VALIDATION.md', 'CONTRIBUTING.md', 'docs/SETUP.md', 'docs/CURRENT.md',
         'lab.py', 'integration.py', 'tests/test_core.py', 'validate.py',
         '.gitignore', '.github/workflows/validate.yml'] + list(REQUIRED)


def main():
    errors = []
    for name in FILES:
        path = ROOT / name
        if not path.is_file() or path.is_symlink():
            errors.append(f'Missing regular source file: {name}')
            continue
        text = path.read_text()
        if path.suffix == '.py':
            try:
                ast.parse(text, filename=name)
            except SyntaxError as error:
                errors.append(f'{name}: {error}')
        if path.suffix == '.md':
            for target in re.findall(r'\]\(([^\s)]+)\)', text):
                if '://' in target or target.startswith(('#', 'mailto:')):
                    continue
                target = target.split('#', 1)[0]
                resolved = (path.parent / target).resolve()
                if not resolved.is_relative_to(ROOT) or not resolved.is_file():
                    errors.append(f'{name}: broken local link {target}')
        # Deliberately high-confidence patterns; not a complete secret detector.
        patterns = [r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',
                    r'gh[pousr]_[A-Za-z0-9]{30,}', r'github_pat_[A-Za-z0-9_]{30,}',
                    r'AKIA[A-Z0-9]{16}']
        if any(re.search(pattern, text) for pattern in patterns):
            errors.append(f'{name}: possible credential material')
        if any(line.rstrip() != line for line in text.splitlines()):
            errors.append(f'{name}: trailing whitespace')
    for name, headings in REQUIRED.items():
        text = (ROOT / name).read_text() if (ROOT / name).exists() else ''
        for heading in headings:
            if f'## {heading}\n' not in text:
                errors.append(f'{name}: missing guide {heading}')
    labs = (ROOT / 'LABS.md').read_text()
    if len(re.findall(r'^## Lab [1-8] — ', labs, re.M)) != 8:
        errors.append('Expected eight distinct guided labs')
    workflow = (ROOT / '.github/workflows/validate.yml').read_text()
    for expected in ['kalilinux/kali-rolling', 'contents: read', 'persist-credentials: false', 'python3 integration.py']:
        if expected not in workflow:
            errors.append('Missing workflow boundary: ' + expected)
    if re.search(r'\$\{\{\s*secrets\.', workflow):
        errors.append('Course workflow must not request repository secrets')
    for error in errors:
        print('FAIL:', error)
    if errors:
        return 1
    print(f'PASS: {len(FILES)} source files, 18 tool guides, 8 labs, local links, syntax and publication checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())

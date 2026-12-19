"""Copy the Markdown guides to a GitHub Wiki checkout and resolve repository links."""

import argparse
from pathlib import Path
import re
from urllib.parse import quote, unquote, urlsplit, urlunsplit


ROOT = Path(__file__).resolve().parents[1]
WIKI = ROOT / 'docs' / 'wiki'


def render(page, repository):
    def link(match):
        url = urlsplit(match.group(1))
        if url.scheme or url.netloc or not url.path or url.path.startswith('/'):
            return match.group(0)
        target = (page.parent / unquote(url.path)).resolve(strict=True)
        if target.parent == WIKI and target.suffix == '.md':
            path = f'wiki/{target.stem}'
        else:
            kind = 'tree' if target.is_dir() else 'blob'
            path = f'{kind}/main/{target.relative_to(ROOT).as_posix()}'
        dest = urlunsplit(('https', 'github.com', f'/{repository}/{quote(path)}', url.query, url.fragment))
        return f']({dest})'

    text = page.read_text(encoding='utf-8')
    # Keep Markdown examples and Rust syntax inside fenced blocks intact.
    parts = re.split(r'(^```[^\n]*\n.*?^```[ \t]*$)', text, flags=re.M | re.S)
    for i in range(0, len(parts), 2):
        parts[i] = re.sub(r'\]\(([^\s)]+)\)', link, parts[i])
    return ''.join(parts)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repository', help='GitHub owner/repo')
    parser.add_argument('destination', type=Path, help='wiki checkout')
    args = parser.parse_args()
    if args.destination.resolve() == WIKI:
        parser.error('use a separate destination for the wiki')
    for source in WIKI.glob('*.md'):
        (args.destination / source.name).write_text(render(source, args.repository), encoding='utf-8')

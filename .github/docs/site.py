"""Validate public HEYEL HTML and generate only the two sites' static files."""
from base64 import b64encode
from datetime import date
from hashlib import sha256
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit

from lxml import html


def digest(text):
    return b64encode(sha256(text.encode()).digest()).decode("ascii")


PAGES = {"terms.html": "index.html", "privacy.html": "privacy.html"}
OPERATOR = "HEYEL 운영자 (Nade)"
SOURCES = frozenset({"guide.html", "index.html", "privacy.html"})
CF_FILES = frozenset({"guide.html", "terms.html", "privacy.html", "_headers", "_redirects", "404.html"})
GUIDE_JS = "hW0sAY7dNQvL4ytANmljZQLMr+IAwOJh0UsyVF3+cZ0="
GUIDE_SITES = {"https://bot.bylnade.com/", "https://news.bylnade.com/"}
# Only the already published operator and Discord privacy contact addresses.
CONTACTS = {"0c8289004142c949c657", "5f1c082a3a5800856c77"}
PRIVATE = re.compile(
    r"호요봇|hoyobot|초안|시행일 미정|공개 전|공개 준비|HOYOBU_|/home/|/tmp/|"
    r"DISCORD_TOKEN|\b\d{17,21}\b|github_pat_|gh[pours]_|/webhooks/|"
    r"CLOUDFLARE_API_TOKEN|BEGIN [A-Z ]*PRIVATE KEY|(?:sk-|cfat_|cfut_)[a-z0-9_-]{16,}|"
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\b01[016789][ .-]?\d{3,4}[ .-]?\d{4}\b|"
    r"\b\d{6}-[1-4]\d{6}\b|\b[\w-]{23,28}\.[\w-]{6}\.[\w-]{25,}\b",
    re.I,
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate(files, *, clean=False):
    require(set(files) in (SOURCES, {"guide.html", "terms.html", "privacy.html"}), "문서 구성 확인 필요")
    trees = {}
    anchors = {}
    policies = []
    for name, source in files.items():
        require(0 < len(source.encode()) <= 1_000_000, "문서 크기 확인 필요")
        doc = html.fromstring(source, parser=html.HTMLParser(recover=False, no_network=True))
        trees[name] = doc
        csp = doc.xpath('//meta[@http-equiv="Content-Security-Policy"]/@content')
        css = doc.xpath('//style/text()')
        require(len(css) == len(doc.xpath('//style')) == 1, "스타일 태그 확인 필요")
        expected = f"default-src 'none'; style-src 'sha256-{digest(css[0])}'; "
        if name == "guide.html":
            expected += f"script-src 'sha256-{GUIDE_JS}'; img-src data:; "
        require(csp == [expected + "base-uri 'none'; form-action 'none'"], "콘텐츠 보안 정책 확인 필요")
        require("HEYEL(헤이엘)" in doc.findtext("head/title", ""), f"{name} 서비스명 확인 필요")
        if name == "guide.html":
            js = doc.xpath('//script/text()')
            require(len(js) == len(doc.xpath('//script')) == 1 and digest(js[0]) == GUIDE_JS,
                    "안내서 스크립트 변경 검토 필요")
            require(not re.search(r"@@\w+@@|\.pdf\b|https?://(?!www\.w3\.org/2000/svg|(?:bot|news)\.bylnade\.com/\")", source, re.I),
                    "안내서의 외부 주소 또는 미처리 항목 확인 필요")
            for link in doc.xpath('//a[@href]'):
                url = urlsplit(link.get('href'))
                if url.scheme or url.netloc:
                    require(link.get('href') in GUIDE_SITES and link.get('target') == '_blank'
                            and {'noopener', 'noreferrer'} <= set(link.get('rel', '').split()),
                            "안내서의 공식 사이트 링크 확인 필요")
        else:
            policies.append(doc)
            require(not doc.xpath('//script'), "정책 문서 스크립트 확인 필요")
            require(doc.xpath('//dl/dt[.="운영자" or .="개인정보처리자 및 보호책임자"]/following-sibling::dd[1]/text()')
                    == [OPERATOR], f"{name} 운영자 표기 확인 필요")
        links = doc.xpath('//header//nav/a[text()="사용 안내"]/@href')
        require(links == ["/guide" if clean else "guide.html"], "안내서 링크 오류")
        current = "/" + name.removesuffix(".html") if clean else name
        require(doc.xpath('//header//a[@aria-current="page"]/@href') == [current], "현재 문서 링크 오류")
        inspected = source + "\n" + doc.text_content() + "\n" + "\n".join(doc.xpath("//@*"))
        require(not PRIVATE.search(inspected), f"{name} 비공개 정보 또는 이전 표기 확인 필요")
        emails = re.findall(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", inspected, re.ASCII)
        require(all(sha256(e.lower().encode()).hexdigest()[:20] in CONTACTS for e in emails),
                f"{name} 추가 이메일 주소 확인 필요")
        require(not doc.xpath('//*[@src or @srcset or @style or @srcdoc or @action or @ping]|'
                              '//link|//base|//iframe|//form|//object|//embed|//comment()|'
                              '//meta[@http-equiv and @http-equiv!="Content-Security-Policy"]|'
                              '//meta[@name="heyel-revision"]|//*[@href and not(self::a) and not(starts-with(@href,"#"))]')
                and not doc.xpath('//@*[starts-with(name(), "on")]'), "외부 리소스 또는 이벤트 속성 확인 필요")
        ids = doc.xpath('//*[@id]/@id')
        anchors[name] = set(ids)
        require(len(ids) == len(anchors[name]), f"{name} 중복된 ID")
    require(len(policies) == 2, "정책 문서 누락")
    # Terms and privacy notices have independent effective dates.
    for doc in policies:
        stamp, = doc.xpath('//time')
        d = date.fromisoformat(stamp.get("datetime"))
        label = f"{d.year}년 {d.month}월 {d.day}일"
        require(stamp.text == label and label in doc.findtext("body/footer", "")
                and f"{label}부터 시행" in doc.text_content(), "시행일 불일치")
    emails = [doc.xpath('//section[@id="operator" or @id="controller"]//a[starts-with(@href,"mailto:")]/@href')
              for doc in policies]
    require(len(emails[0]) == 1 and emails[0] == emails[1], "문의 주소 불일치")
    external, internal = set(), 0
    for name, doc in trees.items():
        for href in doc.xpath('//a/@href'):
            require(bool(href) and not re.search(r"[\x00-\x20\\]", href), "링크 형식 확인 필요")
            url = urlsplit(href)
            if url.scheme == "https" and url.hostname and not url.username and not url.password:
                external.add(href)
            elif url.scheme == "mailto":
                require(href in (emails[0][0], "mailto:privacy@discord.com"), "추가 이메일 주소 확인 필요")
            else:
                target = url.path or name
                if clean and url.path:
                    require(url.path in ("/guide", "/privacy", "/terms"), "고정 문서 경로 오류")
                    target = url.path[1:] + ".html"
                require(not url.scheme and not url.netloc and not url.query and target in trees, f"{name} 문서 경로 오류")
                if url.fragment:
                    require(unquote(url.fragment) in anchors[target], f"{name} 내부 링크 오류")
                internal += 1
    print(f"문서 {len(trees)}개, 내부 링크 {internal}개, 외부 HTTPS 주소 {len(external)}개")


def cloudflare_files(files):
    pages = {name: re.sub(r'href="(guide|privacy|terms)\.html(?=["#])', r'href="/\1', source)
             for name, source in files.items()}
    validate(pages, clean=True)
    hashes = {tag: sorted({f"'sha256-{digest(content)}'" for page in pages.values()
                           for content in html.fromstring(page).xpath(f"//{tag}/text()")})
              for tag in ("script", "style")}
    # Keep Cloudflare's email decoder and browser analytics out of the hash-locked HTML.
    pages["_headers"] = f"""/*
  Content-Security-Policy: default-src 'none'; style-src {' '.join(hashes['style'])}; script-src {' '.join(hashes['script'])}; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
  Referrer-Policy: no-referrer
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()
  Strict-Transport-Security: max-age=31536000
  Cache-Control: public, max-age=0, must-revalidate, no-transform
"""
    pages["_redirects"] = "/ /guide 302\n/index.html /terms 301\n"
    pages["404.html"] = ('<!doctype html><html lang="ko"><meta charset="utf-8">'
                         '<meta name="viewport" content="width=device-width,initial-scale=1">'
                         '<title>문서를 찾을 수 없어요 · HEYEL</title><main><h1>문서를 찾을 수 없어요.</h1>'
                         '<a href="/guide">사용 안내</a> · <a href="/terms">이용약관</a> · '
                         '<a href="/privacy">개인정보 처리방침</a></main></html>')
    return pages


def make_sites(source, revision=None):
    """Take the three GitHub Pages documents as the sole publishing input."""
    require(set(source) == SOURCES, "공개 문서 세 개를 확인하세요.")
    validate(source)
    github = dict(source)
    canonical = {("terms.html" if k == "index.html" else k): v.replace('href="index.html', 'href="terms.html')
                 for k, v in source.items()}
    cloudflare = cloudflare_files(canonical)
    require(set(cloudflare) == CF_FILES, "Cloudflare 배포 파일 확인 필요")
    if revision is not None:
        require(re.fullmatch("[a-f0-9]{40}", revision), "커밋 ID 확인 필요")
        tag = f'<meta name="heyel-revision" content="{revision}">\n'
        for bundle in (github, cloudflare):
            for name in bundle:
                if name.endswith(".html") and name != "404.html":
                    require(bundle[name].count("</head>") == 1, "문서 head 확인 필요")
                    bundle[name] = bundle[name].replace("</head>", tag + "</head>")
    return github, cloudflare


def stage(root, out, revision):
    """CI only. Never recursively copy the checkout or include workflow configuration."""
    require({p.name for p in root.iterdir()} <= SOURCES | {".git", ".github"}, "공개 저장소에 예기치 않은 파일")
    files = {}
    for name in sorted(SOURCES):
        p = root / name
        require(p.is_file() and not p.is_symlink() and p.stat().st_nlink == 1 and p.stat().st_size <= 1_000_000,
                "배포할 일반 파일 확인 필요")
        files[name] = p.read_text(encoding="utf-8")
    github, cloudflare = make_sites(files, revision)
    out.mkdir()
    for host, bundle in (("github", github), ("cloudflare", cloudflare)):
        folder = out / host
        folder.mkdir()
        for name, body in bundle.items():
            (folder / name).write_bytes(body.encode())


if __name__ == "__main__":
    stage(Path.cwd(), Path(sys.argv[1]), sys.argv[2])

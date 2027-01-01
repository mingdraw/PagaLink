"""Build the GitHub release body from the relevant Git history. No network or LLM."""
import argparse
from dataclasses import dataclass
from pathlib import Path
import plistlib
import re
import subprocess
import tomllib

from plugins import PLUGINS, ROOT
from targets import Target

REPO = "https://github.com/mingdraw/PagaLink"
NUMBER = r"(?:0|[1-9][0-9]*)"
TAG = re.compile(rf"(?:plugin-([a-z0-9]+)-)?v({NUMBER}\.{NUMBER}\.{NUMBER})")
LABELS = {"atrust": "aTrust", "easyconnect": "EasyConnect", "anyconnect": "AnyConnect",
          "forticlient": "FortiClient", "tailscale": "Tailscale", "pagagateway": "PagaGateway",
          "mihomo": "Clash(Mihomo)"}
VENDOR = {"atrust": "libreatrust-core", "easyconnect": "ec-compat", "tailscale": "tailscale-rs"}
GROUPS = {"feat": "新增功能", "perf": "体验与性能优化", "fix": "问题修复", "revert": "问题修复"}
INTERNAL = ("chore", "ci", "build", "docs", "test", "style", "refactor")
HEADER = re.compile(r"^([a-z]+)(?:\(([^()]+)\))?!?[:：]\s*", re.I)


def git(*args, cwd=ROOT):
    return subprocess.check_output(["git", *args], cwd=cwd, encoding="utf-8").strip()


def numbers(version):
    return tuple(map(int, version.split(".")))


@dataclass(frozen=True)
class Release:
    tag: str
    plugin: str | None
    version: str
    app: str

    @property
    def base(self):
        return f"v{self.app}"

    @property
    def title(self):
        if self.plugin:
            return f"{LABELS.get(self.plugin, self.plugin)} {self.version} · PagaLink {self.app}"
        return f"PagaLink {self.version}"

    def asset(self, target: Target):
        if self.plugin:
            return f"pagalink_{self.base}_{self.plugin}_v{self.version}_{target.os}_{target.arch}.plugin"
        return target.asset(self.tag)


def validate(tag, root=ROOT):
    match = TAG.fullmatch(tag)
    if not match:
        raise ValueError("expected vX.Y.Z or plugin-<id>-vX.Y.Z")
    plugin, version = match.groups()
    app = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    plist = plistlib.loads((root / "packaging/macos/Info.plist").read_bytes())
    if plist["CFBundleShortVersionString"] != app or not TAG.fullmatch("v" + app):
        raise ValueError("Cargo and macOS must have the same stable version")
    expected = app
    if plugin:
        if plugin not in PLUGINS or plugin == "demo":
            raise ValueError("unregistered or test plugin")
        manifest = root / "adapters" / plugin / "Cargo.toml"
        expected = tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]["version"]
    if version != expected:
        raise ValueError(f"tag {tag} does not match package version {expected}")
    return Release(tag, plugin, version, app)


def previous(spec, tags):
    eligible = []
    for name in tags:
        match = TAG.fullmatch(name)
        if match and match[1] == spec.plugin and numbers(match[2]) < numbers(spec.version):
            eligible.append((numbers(match[2]), name))
    return max(eligible)[1] if eligible else None


def git_commits(revision, paths=(), root=ROOT):
    # NUL separates all three fields, including multiline and empty bodies.
    fields = git("log", "--no-merges", "-z", "--format=%h%x00%s%x00%b", "--end-of-options",
                 revision, "--", *paths, cwd=root).split("\0")
    return zip(fields[::3], fields[1::3], fields[2::3])


def commit_notes(subject, body):
    subject = re.sub(r"^构建\s*\d+[\s:：·-]*", "", subject).strip()
    header = HEADER.match(subject)
    kind = header[1].lower() if header else ""
    scope = (header[2] or "").lower() if header else ""
    explicit = re.findall(r"^(?:Release-note|更新说明)[:：][ \t]*([^\r\n]+)", body, re.I | re.M)
    if explicit:
        items = [s.strip() for s in explicit if s.strip().lower() not in {"", "skip", "none", "无"}]
    elif kind in INTERNAL or re.match(r"^(?:忽略|补充测试|更新文档|更新构建号|合并分支|Merge |Bump )", subject, re.I):
        items = []
    else:
        items = [subject] if subject else []
    return kind, scope, items


def log_entries(revision, *, kind="", scope="", search="", root=ROOT):
    """Show the source commits before release-note deduplication and display limits."""
    for sha, subject, body in git_commits(revision, root=root):
        commit_type, area, items = commit_notes(subject, body)
        if not items or (kind and kind.lower() != commit_type) or (scope and scope.lower() != area):
            continue
        details = "".join(f"\n    {item}" for item in items if not subject.endswith(item))
        if search.casefold() in (subject + details).casefold():
            yield f"{sha} {subject}{details}"


def classify(text):
    if re.match(r"^(?:fix|revert)\b", text, re.I) or re.search("修复|解决|修正|纠正", text):
        return "问题修复"
    if re.match(r"^feat\b", text, re.I) or re.search("新增|支持|增加|接入", text):
        return "新增功能"
    return "体验与性能优化"


def summarize(commits):
    groups = {group: [] for group in GROUPS.values()}
    seen = set()
    for subject, body in commits:
        kind, _, items = commit_notes(subject, body)
        for text in items:
            # A translated note inherits the subject type unless it specifies its own.
            header = HEADER.match(text)
            if header and header[1].lower() in GROUPS:
                group = GROUPS[header[1].lower()]
                text = text[header.end():]
            else:
                group = GROUPS.get(kind) or classify(text)
            text = " ".join(text.split())
            # A commit cannot inject a second heading, HTML, a ping or a remote image.
            text = text.replace("<", "＜").replace(">", "＞").replace("@", "＠").replace("[", "［")
            if not text or text in seen:
                continue
            seen.add(text)
            groups[group].append(text[:177] + "…" if len(text) > 180 else text)
    sections = []
    for group, items in groups.items():
        if items:
            rows = [f"- {s}" for s in items[:24]]
            if len(items) > 24:
                rows.append(f"- 另有 {len(items) - 24} 项{group}，请查看完整提交记录。")
            sections.append(f"### {group}\n\n" + "\n".join(rows))
    return "\n\n".join(sections)


def curated(tag, text):
    sections = re.split(r"^## (.+?)\s*$", text, flags=re.M)
    for title, section in zip(sections[1::2], sections[2::2]):
        if title == tag:
            mark = re.search(r"<!-- through: ([0-9a-f]{40}) -->", section)
            if not mark:
                raise ValueError("a curated release needs a through commit")
            return section.replace(mark[0], "").strip(), mark[1]
    return "", None


def notes(spec, root=ROOT):
    def run(*args):
        return git(*args, cwd=root)
    tags = run("tag", "--merged", "HEAD").splitlines()
    prior = previous(spec, tags)
    paths = []
    if spec.plugin:
        if spec.base not in tags:
            raise ValueError(f"plugin needs the reachable desktop tag {spec.base}")
        if not prior or prior not in run("tag", "--contains", spec.base).splitlines():
            prior = spec.base
        paths = [f"adapters/{spec.plugin}", "apps/session", "crates/transport",
                 "crates/contracts", "crates/gateway-tls", "crates/vpn-net", "crates/underlay"]
        if spec.plugin in VENDOR:
            paths.append("third_party/" + VENDOR[spec.plugin])
    selected, through = curated(spec.tag, (root / "CHANGELOG.md").read_text(encoding="utf-8"))
    if through:
        run("merge-base", "--is-ancestor", through, "HEAD")
        if prior:
            run("merge-base", "--is-ancestor", prior, through)
    start = through or prior
    commits = git_commits(f"{start}..HEAD" if start else "HEAD", paths, root)
    auto = summarize((subject, body) for _, subject, body in commits)
    parts = []
    if spec.plugin:
        parts.append(f"适用于 PagaLink {spec.app}。仅更新 {LABELS.get(spec.plugin, spec.plugin)} "
                     f"至 {spec.version}。在「插件管理」检查更新，选择该插件后下载并重启安装。")
    parts.extend(p for p in (selected, auto) if p)
    if not selected and not auto:
        parts.append("本次发布未单独列出用户可见的变化，详见提交记录。")
    history = f"compare/{prior}...{spec.tag}" if prior else f"commits/{spec.tag}"
    parts.extend(["<!-- pagalink:details -->", f"[查看提交记录]({REPO}/{history})"])
    if spec.plugin:
        parts.append(f"[主程序和其他插件的对应源码]({REPO}/archive/refs/tags/{spec.base}.zip)")
        parts.append(f"每个平台的 `.plugin.json` 和 `.plugin.parts` 由客户端配套使用。"
                     f"首次安装请先下载[完整应用]({REPO}/releases/tag/{spec.base})。"
                     "附件摘要见 `checksums.txt`，插件源码见 Source code。")
        return "\n\n".join(parts) + "\n"
    parts.append("手动安装只需下载对应平台的完整包，内含全部随包插件。`.json` 和 `.parts` 供应用内增量更新使用。"
                 "支持独立更新的客户端在「主程序更新」中保留本机 VPN 插件，在「插件管理」中逐项检查和更新插件。")
    parts.append("请选择与处理器匹配的版本。Intel 和 AMD 选 amd64，Apple 芯片和其他 64 位 ARM 设备选 arm64。\n\n"
                 "- Linux 解压 tar.gz 后运行 PagaLink。\n"
                 "- macOS 打开 DMG，将 PagaLink 拖到「应用程序」。使用临时签名，未经公证。\n"
                 "- Windows 解压整个 ZIP 后运行 PagaLink.exe。未使用商业代码签名，UAC 可能显示未知发布者。\n\n"
                 "六个安装包的 SHA-256 校验值见 `checksums.txt`。从下方的 Source code (zip) 或 Source code (tar.gz) "
                 "下载本次发布的源码，解压后在项目根目录运行 `cargo fetch --locked` 获取锁定版本的依赖源码。")
    return "\n\n".join(parts) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("tag", nargs="?", help="release tag matching the package version")
    mode.add_argument("--log", nargs="?", const="HEAD", metavar="REV",
                      help="list release-note commits in a Git range (default: HEAD history)")
    parser.add_argument("--type", dest="kind", default="", help="filter --log by commit type, e.g. fix")
    parser.add_argument("--scope", default="", help="filter --log by exact scope, e.g. atrust")
    parser.add_argument("--search", default="", help="search --log subjects and release notes, ignoring case")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--github-output", type=Path,
                        help="validate the checked-out tag and write CI metadata only unless --out is given")
    args = parser.parse_args()
    if args.log is not None:
        if args.out or args.github_output:
            parser.error("--log is read-only and cannot be used with release outputs")
        try:
            for item in log_entries(args.log, kind=args.kind, scope=args.scope, search=args.search):
                print(item)
        except subprocess.CalledProcessError as error:
            # Git has already written the invalid revision or repository error to stderr.
            parser.exit(error.returncode)
        return
    if args.kind or args.scope or args.search:
        parser.error("--type, --scope and --search require --log")
    spec = validate(args.tag)
    if args.github_output:
        if git("rev-parse", f"refs/tags/{spec.tag}^{{commit}}") != git("rev-parse", "HEAD"):
            raise ValueError("release tag does not point to this checkout")
        with args.github_output.open("a", encoding="utf-8") as output:
            print(f"plugin={spec.plugin or ''}\ntitle={spec.title}\nbase={spec.base}", file=output)
        # Matrix jobs have a shallow checkout. Only publish needs the full tag history.
        if not args.out:
            return
    body = notes(spec)
    if args.out:
        args.out.write_text(body, encoding="utf-8", newline="\n")
    else:
        print(body, end="")


if __name__ == "__main__":
    main()

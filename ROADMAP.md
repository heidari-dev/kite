# Roadmap

What is planned, in the order it is likely to happen. Dates are not promised; each item links to the
issue where it is tracked. What exists today is in the [README](README.md#status).

## 0.1.0: Android with Linux and Windows

`main` is at release candidate `0.1.0-rc.2`. The Android app, the Linux and Windows computers, USB and
WiFi, the kill switch and the installers are in it. What is left is a last security review, one more
candidate, and the Android signing key in CI ([docs/releasing.md](docs/releasing.md)). Open work is on the
[v0.1.0 milestone](https://github.com/heidari-dev/kite/milestone/1).

## After 0.1.0: Mac and iPhone

The Mac package and the iPhone app exist and are built in CI, but only GitHub's runners have run them.
Work on them goes on after 0.1.0, and it needs people with the devices.

## Not planned

- A hosted service, account or server of ours in the data path. Traffic goes only between your
  phone and your computer.
- A WebView or Electron app. The apps stay native so that they use little memory.

## Ongoing

- Keeping the supply chain honest: dependency advisories
  ([#63](https://github.com/heidari-dev/kite/issues/63)), and the [threat model](docs/threat-model.md)'s
  list of known gaps.
- A second maintainer, so that the project does not depend on one person
  ([GOVERNANCE.md](GOVERNANCE.md)).

Ideas go in [Discussions](https://github.com/heidari-dev/kite/discussions) or a feature issue.

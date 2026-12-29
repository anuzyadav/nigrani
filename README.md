# Nigrani निगरानी

[![tests](https://github.com/anuzyadav/nigrani/actions/workflows/tests.yml/badge.svg)](https://github.com/anuzyadav/nigrani/actions/workflows/tests.yml)

Paste an access log. Nigrani shows who came, when, and which visits look like an attack.

**[Open it in your browser](https://anuzyadav.github.io/nigrani/)**

[![Nigrani: read a web server log and spot trouble](preview.jpg)](https://anuzyadav.github.io/nigrani/)

You can also download it and double-click `index.html`. Nothing to install, and it works offline. There is also a [PDF guide](Guide.pdf).

## How to use it

1. Press Choose a file, or paste lines from your Apache or Nginx access log.
2. Look at the chart to see busy hours. Red shows suspicious visits.
3. Read the list of findings. Each one says what it means and what to do.
4. The table shows the addresses that sent the most suspicious visits.

## How it works

The logic is in [`engine.js`](engine.js), apart from the page, with no libraries.

- Each line is split into address, time, request, status and browser, following the common and combined log formats.
- Web addresses are decoded up to three times, because attackers hide their words with extra encoding.
- Rules look for known signs, such as ../ or requests for .env files.
- It also counts: many refused sign-ins, or many missing pages from one address, are signs of guessing.

## What it cannot do

- A suspicious visit is not proof of a break-in. Check whether the status was 200.
- It knows common signs only. A careful attacker can stay unseen.
- It reads logs in the browser, so files over about 50 MB will be slow.

## Tests

```
npm test
```

## Credits

Fonts: Pragati Narrow, Mukta, IBM Plex Mono, SIL Open Font License 1.1.

Developed by [Anuz Yadav](https://www.instagram.com/anuzz_yadu/). MIT licence.

# Installation & Quick Start

## Requirements

- **Node.js** `>=18.0.0`
- **npm** (included with Node.js)

## Install Options

### 1. Run directly with `npx` (recommended)

```bash
npx sinkhound .
```

### 2. Install globally

```bash
npm install -g sinkhound
sinkhound --version
```

### 3. Programmatic ESM import

```js
import { scan, scanSource, compareReports, VERSION } from 'sinkhound';

const report = scan('./src', { minSeverity: 'medium' });
console.log(VERSION, report.stats.score, report.stats.grade);
```

## First-Time Repository Setup

### Create a starter config

```bash
sinkhound init
```

This creates `.sinkhoundrc.json` in the current directory.

### Install the Git pre-commit hook

```bash
sinkhound hook install
```

This installs `.git/hooks/pre-commit` to run `npx sinkhound --changed-only --fail-on high` before every commit.

### Adopt on an existing codebase (Baseline)

```bash
# Record current findings so you only fail on newly introduced issues
npx sinkhound . --write-baseline .sinkhound-baseline.json

# Future scans skip acknowledged baseline fingerprints
npx sinkhound . --baseline .sinkhound-baseline.json --fail-on high
```

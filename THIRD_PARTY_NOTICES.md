# Third-Party Notices

SoVaEye incorporates open-source third-party software packages. All third-party components remain subject to their respective original licenses and copyright holders.

This notice summarizes direct runtime and build dependencies declared in `package.json`. Full license texts are installed in `node_modules/<package>/LICENSE*` when dependencies are resolved.

## Runtime Dependencies

| Package | Version Range | License | Purpose |
| :--- | :--- | :--- | :--- |
| `@google/genai` | `^3.6.1` | Apache-2.0 | Optional server-side Google Gemini AI provider SDK |
| `@tailwindcss/vite` | `^4.3.3` | MIT | Tailwind CSS v4 Vite integration |
| `@vitejs/plugin-react` | `^6.1.1` | MIT | React Fast Refresh and JSX transform for Vite |
| `dotenv` | `^17.2.3` | BSD-2-Clause | Local environment variable loading |
| `express` | `^4.21.2` | MIT | HTTP server, middleware, and REST API routing |
| `js-yaml` | `^5.5.0` | MIT | YAML parsing for offline infrastructure ingestion |
| `jszip` | `^3.10.2` | MIT OR GPL-3.0-or-later | Archive packaging for evidence and export bundles |
| `lucide-react` | `^0.546.0` | ISC | Enterprise UI iconography |
| `motion` | `^12.23.24` | MIT | Controlled UI transitions |
| `pdfkit` | `^0.21.0` | MIT | Server-side executive PDF report generation |
| `react` | `^19.0.1` | MIT | Frontend UI library |
| `react-dom` | `^19.0.1` | MIT | React DOM renderer |
| `recharts` | `^3.11.1` | MIT | Telemetry and posture charts |
| `ssh2` | `^1.17.0` | MIT | Read-only SSH transport for authorized infrastructure adapters |
| `vite` | `^8.3.0` | MIT | Frontend bundler and build toolchain |

## Type Definitions & Build Toolchain

| Package | Version Range | License | Purpose |
| :--- | :--- | :--- | :--- |
| `@types/express` | `^4.17.21` | MIT | TypeScript definitions for Express |
| `@types/js-yaml` | `^4.0.9` | MIT | TypeScript definitions for js-yaml |
| `@types/node` | `^22.14.0` | MIT | TypeScript definitions for Node.js |
| `@types/pdfkit` | `^0.17.7` | MIT | TypeScript definitions for pdfkit |
| `@types/react` | `^19.3.0` | MIT | TypeScript definitions for React |
| `@types/react-dom` | `^19.3.0` | MIT | TypeScript definitions for React DOM |
| `@types/ssh2` | `^1.15.6` | MIT | TypeScript definitions for ssh2 |
| `autoprefixer` | `^10.4.21` | MIT | CSS vendor prefixing |
| `esbuild` | `^0.25.0` | MIT | Fast JavaScript/TypeScript bundling |
| `tailwindcss` | `^4.3.3` | MIT | Utility-first CSS framework |
| `tsx` | `^4.21.0` | MIT | TypeScript execution runtime |
| `typescript` | `^7.0.2` | Apache-2.0 | Static TypeScript compiler |

## Runtime Platform & Typography

- **Node.js built-in modules (`node:sqlite`, `node:crypto`, `node:https`, `node:dns`, `node:fs`, `node:test`)**: Provided by Node.js (MIT License).
- **Web Fonts (`Plus Jakarta Sans`, `DM Sans`, `JetBrains Mono`)**: Loaded via open-source SIL Open Font License (OFL 1.1) font families.

## Ownership

SoVaEye itself is created and developed by **Mohammad Hossein Sokhanfar** and distributed under the terms of the [MIT License](./LICENSE).

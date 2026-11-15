# GAI web design system

Decided 2026-11-15 (PORTAL-PLAN §11, decision 22). The GAI portal uses the **same design system as
the Agentic ERP**: the same UI kit, colour tokens, type and layout patterns, so both products look
and behave alike and Antigravity writes the same component code for both. GAI keeps its own
architecture (Vite single-page app, FastAPI, Keycloak); the table at the end says what differs and why.

Built by Antigravity in WP-10 T4. Claude audits against this page (`docs/qa/QA_AUDIT.md` B9).

## 1. UI stack

| Part | Choice | Pin |
| --- | --- | --- |
| Build and runtime | Vite + React 18 + TypeScript 5, a static single-page app served by Caddy | exact versions in `web/package.json` + `package-lock.json` |
| Styling | Tailwind CSS v3 + `tailwindcss-animate`, PostCSS, Autoprefixer | Tailwind `3.4.x` |
| Components | shadcn/ui, style `new-york`, on Radix UI primitives; `cn()` in `web/src/lib/utils.ts` (`clsx` + `tailwind-merge`); `class-variance-authority` for variants | the CLI is **always** `npx shadcn@2.3.0 add <component>`; never `shadcn@latest` (it targets Tailwind v4 and overwrites `globals.css`) |
| Icons | Lucide React | exact version |
| Routing and data | TanStack Router, TanStack Query, the generated OpenAPI client | exact versions |
| Data grids | AG Grid Community, themed with the tokens below (`web/src/styles/ag-grid.css`) | exact version |
| Config and diff viewer | Monaco (diff mode), light theme mapped to the tokens | exact version |
| Calendar | FullCalendar standard, styled with the tokens | exact version |
| Charts | Apache ECharts, palette from §3 | exact version |
| Paths | React Flow (`@xyflow/react`) | exact version |

Mantine (named in the first plan) is **not** used.

## 2. Colour tokens

From the ERP's `tailwind.config.ts`, added under `theme.extend.colors.brand`:

| Token | Tailwind class | Hex (DEFAULT / variants) | Use in GAI |
| --- | --- | --- | --- |
| Brand Red | `brand-red` | `#D92429` / hover `#BA1C20` / light `#FDF2F2` | **Logo and the active-menu underline only** (see §4) |
| Brand Charcoal | `brand-charcoal` | `#211E1F` / dark `#171516` / light `#353133` / muted `#4A4547` | Top bar, headings, body text |
| Deep Blue | `brand-deepBlue` | `#045081` / light `#E6EFF5` / dark `#033B60` | **Primary buttons** (Approve, Run, Back up, Reserve), focus ring, links, table header accents |
| Steel Blue | `brand-steelBlue` | `#4D81BD` / light `#EDF3FA` / dark `#3B699C` | Info badges and highlights. As **text** only the dark `#3B699C` (`#4D81BD` is 4.05:1 on white, below 4.5:1) |
| Teal | `brand-teal` | `#038181` / light `#E6F3F3` / dark `#026262` | Scheduled, completed metrics |
| Warm Grey | `brand-warmGrey` | `#766E65` / light `#EBE9E6` / border `#D5D1CC` | Captions, secondary text, input borders |
| Canvas / surface | `bg-[#F8F9FA]` / `bg-white` | `#F8F9FA` / `#FFFFFF` | Page background / cards and tables |

`web/src/styles/globals.css` is the ERP file as is: the Lato import, the shadcn HSL variables
(`--background` `#F8F9FA`, `--foreground` `#211E1F`, `--card` white, `--secondary`/`--muted`
`#EBE9E6`, `--muted-foreground` `#766E65`, `--accent` `#EDF3FA`, `--accent-foreground` `#045081`,
`--destructive` `#B91C1C`, `--border` `#E5E7EB`, `--input` `#D5D1CC`, `--ring` `#045081`,
`--radius` 0.5rem) with **one GAI change**:

```css
--primary: 203.5 94% 26.1%;            /* #045081 deep blue (the ERP uses brand red here) */
--primary-foreground: 0 0% 100%;
```

## 3. Status colours

The ERP's semantic set, mapped to GAI's meanings. One component, `StatusBadge`, takes a status
value and picks the colour from one table in `web/src/lib/status.ts`; no page sets status colours
by hand.

| ERP meaning | Classes | GAI statuses |
| --- | --- | --- |
| Healthy / verified | `bg-emerald-50 text-emerald-700 border-emerald-200` | Implemented, Already allowed, Closed, backup OK, Saved (no change), Not seen on any device, PIR as expected |
| Warning | `bg-amber-50 text-amber-900 border-amber-300` | Pending implementation, Re-work requested, Engineer decides, Window passed, PIR due, Drift unresolved < 7 days |
| Critical | `bg-red-50 text-red-800 border-red-300` | Failed / Rolled back, Rejected, **Internet**, Drift (no FCR), backup failed, GAI was wrong, Emergency |
| Neutral | `bg-zinc-100 text-zinc-600 border-zinc-200` | Deferred, Cancelled, Uploaded, No change, Superseded |
| Info | `bg-brand-steelBlue-light text-brand-steelBlue-dark border-sky-200` | In review, GAI analysis, Needs a rule, Partially implemented, Changed (with FCR) |
| Scheduled | `bg-brand-teal-light text-brand-teal-dark border-teal-200` | Scheduled, Final approval |
| AI / agent | `bg-sky-50 text-[#045081] border-sky-200` | Agent-proposed correction, agent explanation, Engineer-authored (with the user icon instead of the spark) |

Every badge also carries a **word** and a Lucide icon, never colour alone (colour-blind users,
printed reports).

Measured contrast (WCAG 2.2, text on its own background): deep blue on white 8.5:1; charcoal on
canvas 15.7:1; warm grey on white 5.0:1 and on canvas 4.76:1; red-800 on red-50 7.6:1; amber-900 on
amber-50 8.75:1; emerald-700 on emerald-50 5.2:1; zinc-600 on zinc-100 7.0:1; steel-blue dark on its
light 5.1:1; teal dark on its light 6.3:1; `#045081` on sky-50 8.0:1; destructive `#B91C1C` on white
6.5:1. Brand red on charcoal is 3.3:1: fine for the active-menu underline (non-text, ≥ 3:1), never
for text.

## 4. Why GAI's primary is deep blue, not brand red

In GAI, red already means **deny, failed, internet rule, reject and drift**. A red **Approve** button
would read as a warning on the screens where an engineer must think hardest. So in GAI:

- primary buttons and links are deep blue `#045081` (the ERP already uses it for "primary
  operational action buttons");
- brand red appears only in the logo and the active-menu underline in the charcoal top bar;
- destructive actions (Reject, Cancel FCR, Delete schedule) use the outline style with `#B91C1C`
  text and border, and a confirm dialog (`AlertDialog`).

## 5. Type

- **Lato** 300 / 400 / 700 / 900 for all text.
- **Mono** (`font-mono`) for IP addresses, prefixes, ports, ticket and FCR numbers, hashes, config
  lines, counters and KPI numbers.
- Field and section labels: `text-xs font-bold uppercase tracking-wider text-zinc-500`.

## 6. Layout

- **Top bar:** sticky, `bg-brand-charcoal`, white text. Left: GAI logo (brand red mark), the
  LAB/PROD badge. Menus: **Home**, **My queue** (count), **Changes** (FCRs, Upload FCR, Change
  calendar, Implementation status, GAI defects), **Devices** (Config backups, Show commands, Compare,
  Drift), **IPAM** (VLAN and subnet planner, Public IP tracker), **System** (Runs and logs, Audit log,
  Admin). Right: search (Ctrl K), notifications, the user name with a **role pill** (Engineer,
  Senior, Principal, HOD, Change manager, Auditor, Admin). Menus a role can't use are hidden; menus
  of a later phase are shown greyed with "coming in phase N".
- **Page container:** `min-h-screen flex flex-col bg-[#F8F9FA]`, inner
  `max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8 flex flex-col gap-6`. Wide grids (devices,
  flows, audit) may use the full width.
- **Cards:** `bg-white rounded-xl border border-zinc-200/80 shadow-sm p-5`.
- **KPI strip:** `grid grid-cols-2 lg:grid-cols-4 gap-3.5`, a small coloured icon badge top right,
  the value in `text-2xl font-black font-mono`. GAI's home page uses two rows (changes; devices
  and IPAM).
- **FCR page:** header with the references (SD ticket, GCR, GNOC CR, email subject), the stage
  progress bar, the implementation status badge; shadcn `Tabs`: Overview, Flows, Config per firewall,
  Files and evidence, Findings, Approvals, Schedule, Status history, Audit; the action panel on the
  right (Approve / Send back for re-work / Reject, the plan hash).
- Below 1024 px the menus collapse into a sheet (`Sheet`), cards stack, and grids scroll sideways
  inside their card.

## 7. Dark mode

The ERP is light only. GAI keeps its planned dark mode (NOC screens at night) with a `.dark` token
set in `globals.css` derived from the same palette: background `#171516`, card `#211E1F`, foreground
`#F8F9FA`, muted foreground `#C8C4C0` (9.5:1 on the card), primary `#4D81BD` with white text on
`#3B699C` buttons, and the status badges as `*-950` backgrounds with `*-300` text. Light is the
default; the user's choice is remembered.

## 8. Where GAI differs from the ERP, and why

| ERP | GAI | Why |
| --- | --- | --- |
| Next.js 14 App Router, server components, route handlers | Vite single-page app behind Caddy | GAI's UI is a client-heavy console (live run streams, Monaco, grids, calendar); one server (FastAPI) holds all logic |
| Route handlers query Postgres with `pg` | The browser talks only to the FastAPI API | Approvals must go through one guarded path: OPA, separation-of-duty triggers, the audit chain |
| Own login: `jose` HS256 cookie + bcrypt | Keycloak (OIDC code + PKCE) | MFA, AD over LDAPS, step-up MFA for final approval (decisions 6 and 13) |
| Primary = brand red | Primary = deep blue | §4 |
| Light only | Light default, dark optional | §7 |

## 9. Checks (WP-10 T4 acceptance; QA_AUDIT B9)

1. `web/src/lib/status.test.ts`: every status value in the API's enums has a `StatusBadge` mapping
   (a new status without a colour fails the build).
2. A contrast test computes WCAG ratios for every token pair in §3 and §7 (light and dark) and fails
   below 4.5:1 for text and 3:1 for non-text.
3. A guard script fails CI if `components.json` or `package.json` scripts call `shadcn@latest`, or if
   `globals.css` loses the GAI `--primary` override.
4. axe-core: no serious or critical violations on every page, light and dark.

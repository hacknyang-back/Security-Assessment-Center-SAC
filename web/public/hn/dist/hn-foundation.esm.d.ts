// Types of dist/hn-foundation.esm.js (TypeScript finds this file by its name). The same names are on window.HN: see the end.
// tests/test_static.py compares the names with src/js/index.js; examples/reference-react is compiled against it.

export type Layout = 'ember' | 'classic';
/** 'arena' and 'dense' are looks with a file of their own, offered only when initLook is told where the files are. */
export type Design = Layout | 'arena' | 'dense';
export type Theme = 'light' | 'dark';
export type ThemeChoice = Theme | 'system';
export type UsageState = 'ok' | 'warn' | 'crit' | 'unknown';
export type State = UsageState | 'perm';
/** Milliseconds since 1970, ISO text or a Date. */
export type Time = number | string | Date;
export type IconSource = string | (() => Element);

export const version: string;

// ── look
export const DESIGNS: readonly Layout[];
export const SKINS: Readonly<Record<'arena' | 'dense', Layout>>;
export const THEMES: readonly Theme[];
export const RETIRED: Readonly<Record<string, Design>>;
export interface LookOptions { prefix?: string; themeKey?: string; designKey?: string; designs?: Design[]; design?: Design; skins?: string; labels?: { dark?: string; light?: string } }
export function initLook(options?: LookOptions): void;
/** The brightness in effect by the user's choice or, without one, by the OS. */
export function getTheme(): Theme;
/** 'system' when the user has not chosen. */
export function getThemeChoice(): ThemeChoice;
/** 'system' forgets the choice. store: false = only until the next load. */
export function setTheme(theme: ThemeChoice, options?: { store?: boolean }): void;
export function toggleTheme(): void;
export function getDesign(): Design;
export function getDesigns(): Design[];
/** The layout under the look. */
export function getLayout(): Layout;
/** false: the look's file could not be read, nothing changed. */
export function setDesign(design: Design): Promise<boolean>;
export const HNTheme: { current(): Theme; set(theme: Theme, store?: boolean): void; toggle(): void; init(options?: { key?: string; labels?: { dark?: string; light?: string } }): void };

// ── usage
export interface Thresholds { warn: number; crit: number }
export const THRESHOLDS: Thresholds;
export const CPU_WINDOW: number;
export function usageState(percent: number, thresholds?: Thresholds): UsageState;
export function mean(values: number[]): number;
export function sustained(values: number[], samples?: number): number;
export interface GaugeElement extends HTMLDivElement { set(percent: number, state: UsageState, options?: { text?: string; valuetext?: string }): void }
export function gauge(options?: { label?: string }): GaugeElement;

// ── doing less
export interface EveryOptions { onShow?: (() => unknown) | false; stuckAfter?: number }
export function every(ms: number, fn: () => unknown, options?: EveryOptions): () => void;
export interface Share { <T>(key: string, fn: () => T | Promise<T>): Promise<T>; drop(key?: string): void }
export function createShare(): Share;
export type LatestResult<T> = { current: true; value: T } | { current: false; value?: T };
export function latest(): { run<T>(fn: () => T | Promise<T>): Promise<LatestResult<T>>; cancel(): void };
export interface Scope {
  readonly destroyed: boolean;
  readonly signal: AbortSignal;
  add<T>(cleanup: T): T;
  on(target: EventTarget, type: string, listener: (event: any) => void, options?: boolean | AddEventListenerOptions): void;
  every(ms: number, fn: () => unknown, options?: EveryOptions): void;
  timeout(ms: number, fn: () => void): void;
  observe<T extends { observe(...args: any[]): void; disconnect(): void }>(observer: T, ...args: Parameters<T['observe']>): T;
  destroy(): void;
}
export function scope(): Scope;
export function mark(name: string): number;
export interface StartupReport { firstByte: number | null; domContentLoaded: number | null; load: number | null; firstPaint: number | null; firstContentfulPaint: number | null; marks: Record<string, number>; requests: number; transferBytes: number }
export function startupReport(): StartupReport;

// ── words, elements
export function L(key: string, vars?: Record<string, string | number>): string;
/** The words replace the built-in ones in every language: call it again after the language changed. language: pins the foundation to it, whatever <html lang> says. */
export function setLabels(words: Record<string, string>, language?: string): void;
export type Child = Node | string | number | false | null | undefined | Child[];
export function h(tag: string, props?: Record<string, unknown> | Child, ...children: Child[]): HTMLElement;
export function icon(name: IconSource, className?: string): Element;
export function registerIcons(icons: Record<string, string | string[]>): void;
export function hasIcon(name: string): boolean;

// ── honest state
export function stateWord(state?: State | string): string;
export interface Freshness {
  readonly el: HTMLElement; reason: string;
  readonly state: 'loading' | 'live' | 'cached' | 'stale' | 'error'; readonly at: number | null;
  /** at and now from the same clock. Seconds are not milliseconds: multiply them. */
  ok(sample?: { at?: Time; now?: Time; source?: 'live' | 'cached' }): void;
  fail(reason?: unknown): void; loading(): void; destroy(): void;
}
export function freshness(options?: { staleAfter?: number; watch?: HTMLElement | null; onChange?: ((state: Freshness['state']) => void) | null }): Freshness;
export type BlockKind = 'loading' | 'empty' | 'error' | 'denied' | 'unsupported';
export function block(kind: BlockKind, options?: { title?: string; detail?: unknown; action?: { label: string; run: (event: MouseEvent) => void } }): HTMLElement;
export type ResultStatus = 'success' | 'unverified' | 'no_change' | 'failed' | 'permission_required' | 'confirmation_required' | 'invalid' | 'unsupported';
export const RESULT_STATUS: ResultStatus[];
export function result(outcome: { status: ResultStatus; title?: string; reason?: string; observed?: string | number | boolean | null; undo?: { label?: string; run: (event: MouseEvent) => void } }): HTMLElement;
export interface MetricDefinition { id: string; label: string; kind: 'usage' | 'value'; unit?: string; href?: string; thresholds?: Thresholds }
export interface MetricValue { value?: number | string | null; judge?: number; state?: State; note?: string; foot?: string }
export function metrics(definitions: MetricDefinition[]): { el: HTMLElement; set(id: string, value?: MetricValue): void };
export interface Check { label: string; state?: State; value?: string | number | null; href?: string }
export function verdict(): { el: HTMLElement; set(checks: Check[]): void };
export function outlet(el: HTMLElement): { show(render: (box: HTMLElement, scope: Scope) => unknown): Promise<boolean>; destroy(): void };

// ── the frame
export interface NavItem { id: string; label: string; href?: string; icon?: IconSource; permission?: string; disabled?: boolean | string }
export interface NavSection { id: string; label: string; icon: IconSource; items: NavItem[] }
export type NavEntry = NavSection | (NavItem & { icon: IconSource });
export interface Brand { name: string; family?: string; href?: string; mascot?: { src: string; alt: string; /** a picture that is not square is shown whole instead of cropped */ fit?: 'contain' } }
export interface Target { name: string; note?: string; state?: UsageState | string; icon?: IconSource; onOpen?: (event: MouseEvent) => void }
export interface Action { label: string; icon?: IconSource; primary?: boolean; run: (event: MouseEvent) => void }
export interface User { name: string; onLogout?: (event: MouseEvent) => void }
export interface Adapter {
  brand: Brand; nav: NavEntry[];
  can?: (permission: string, item: NavItem) => boolean;
  routing?: 'hash' | 'path'; active?: string | null;
  onRoute?: (item: NavItem | null) => void;
  /** The product's router: gets plain clicks on the frame's links; the browser does not follow them. */
  navigate?: (href: string) => void;
  /** An element that is already in the page. NOT one that React or Vue rendered: draw into shell.main instead (docs/INTEGRATION.md). */
  main?: HTMLElement;
  target?: Target | null; actions?: (Action | Node)[]; search?: { label?: string; shortcut?: string; onOpen: () => void };
  user?: User | Node | null; status?: Node | (Node | null | undefined)[] | null;
  storagePrefix?: string;
  /** false: no brightness and layout buttons. { system: true }: the picker also offers "follow the system". */
  lookPicker?: boolean | { system?: boolean };
}
/** Parts that update() may change; the others are read once. */
export type AdapterChanges = Partial<Pick<Adapter, 'brand' | 'nav' | 'can' | 'active' | 'target' | 'actions' | 'search' | 'user' | 'status' | 'onRoute' | 'navigate'>>;
export interface Shell {
  readonly el: HTMLElement; readonly main: HTMLElement;
  update(changes?: AdapterChanges): void;
  /** Reads the address again (routing 'hash' or 'path'), after a router changed it. */
  sync(): void;
  setActive(id?: string | null): void; setNav(nav: NavEntry[]): void; setBadge(id: string, value?: number | string | null): void;
  setTarget(target?: Target | null): void; setStatus(...nodes: (Node | null | undefined | (Node | null | undefined)[])[]): void;
  setUser(user?: User | Node | null): void; setImmersive(on: boolean): void; destroy(): void;
}
export function validateAdapter(adapter: Partial<Adapter>): string[];
export function createShell(mount: Element, adapter: Adapter): Shell;

declare global {
  /** dist/hn-foundation.js (without a bundler) */
  // eslint-disable-next-line no-var
  var HN: Readonly<typeof import('./hn-foundation.esm.js')>;
}

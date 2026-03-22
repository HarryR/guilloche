export interface Layer {
    readonly R: number;
    readonly r: number;
    readonly d: number;
    readonly phase: number;
}

export interface Params {
    readonly layers: Layer[];
    readonly hues: number[];
    readonly revolutions: number;
    readonly borderWaves: number;
    readonly borderAmp: number;
}

export interface StampOptions {
    pairs?: Record<string, string>;
    secret?: string;
    digest?: Uint8Array;
    size?: number;
    quadrant?: number;
}

export function canonicalise(
    pairs: Record<string, string>
): string;

export function digestFromKv(
    pairs: Record<string, string>,
    secret?: string
): Uint8Array;

export function paramsFromDigest(
    digest: Uint8Array
): Params;

export function hueToRgb(
    h: number,
    saturation?: number,
    lightness?: number
): [number, number, number];

export function renderEps(
    params: Params,
    digestHex: string,
    size?: number,
    quadrant?: number
): string;

export function stamp(opts: StampOptions): string;

// The animation loop shared by the packet fields and the explanatory
// scenes: a canvas sized to its box at the device's pixel ratio, drawn
// on requestAnimationFrame only while it is on screen and the tab is
// visible, once (a still) when the visitor prefers reduced motion, in
// colours read from the page's CSS variables so a theme switch repaints
// it. Nothing here runs on import: drive() is called from an effect, and
// returns a Player the page can pause, step and seek with.

/** The colours and font a renderer draws with, read from CSS. */
export interface Colors {
  ink: string;
  /** Secondary text, for labels. */
  ink2: string;
  /** The ground the canvas stands on. */
  paper: string;
  red: string;
  mono: string;
}

/** Something that draws a frame of an animation onto a canvas. */
export interface Renderer {
  /** Called when the canvas changes size, in CSS pixels. */
  resize(width: number, height: number, dpr: number): void;
  /** Draws the frame at `t` seconds; the canvas is already cleared. */
  draw(ctx: CanvasRenderingContext2D, t: number, colors: Colors): void;
}

/** How drive() runs a renderer. */
export interface DriveOptions {
  /** The CSS variable for the glyphs' colour. */
  inkVar?: string;
  /** The CSS variable for the red (dropped) glyphs. */
  redVar?: string;
  /** The CSS variable for the ground, for an inverted section. */
  paperVar?: string;
  /** The time drawn as the still when motion is reduced. */
  stillTime?: number;
  /** The time of the first frame. */
  startTime?: number;
  /** Called with the time of every frame drawn. */
  onFrame?: (t: number) => void;
}

/** A running animation, for the page's controls. */
export interface Player {
  /** Stops for good: drops the observers and listeners. */
  stop(): void;
  /** Plays from where it is (nothing moves with reduced motion). */
  play(): void;
  /** Holds the current frame. */
  pause(): void;
  /** Goes to `t` seconds and draws that frame. */
  seek(t: number): void;
  /** The time of the current frame. */
  time(): number;
  /** True unless paused by the page. */
  playing(): boolean;
}

function readColors(el: Element, opts: DriveOptions): Colors {
  const style = getComputedStyle(el);
  const get = (name: string, fallback: string): string =>
    style.getPropertyValue(name).trim() || fallback;
  return {
    ink: get(opts.inkVar ?? '--e-ink', '#111111'),
    ink2: get('--e-ink-2', '#3c3c3a'),
    paper: get(opts.paperVar ?? '--e-paper', '#f6f6f3'),
    red: get(opts.redVar ?? '--e-red', '#e0312b'),
    mono: get('--e-mono', 'ui-monospace, monospace'),
  };
}

/**
 * Runs `renderer` on `canvas` until the returned player is stopped.
 *
 * The canvas is sized from its CSS box with a ResizeObserver, at the
 * device pixel ratio (capped at 2). Frames are drawn only while the
 * canvas intersects the viewport and the document is visible; with
 * prefers-reduced-motion one frame at `stillTime` is drawn instead, and
 * redrawn on resize or theme change; seek() still moves it. The mean
 * cost of a frame over the last 60, in milliseconds, is written to
 * `canvas.dataset.frameMs`.
 */
export function drive(
  canvas: HTMLCanvasElement,
  renderer: Renderer,
  opts: DriveOptions = {},
): Player {
  const ctx = canvas.getContext('2d');
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
  let time = reduced.matches ? opts.stillTime ?? opts.startTime ?? 0
    : opts.startTime ?? 0;
  if (!ctx) {
    return {
      stop: () => undefined, play: () => undefined,
      pause: () => undefined, seek: () => undefined, time: () => time,
      playing: () => false,
    };
  }
  let colors = readColors(canvas, opts);
  let last = 0;
  let raf = 0;
  let visible = false;
  let sized = false;
  let paused = false;
  let spent = 0;
  let frames = 0;

  const render = (t: number): void => {
    if (!sized) {
      return;
    }
    const start = performance.now();
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    renderer.draw(ctx, t, colors);
    opts.onFrame?.(t);
    spent += performance.now() - start;
    frames += 1;
    if (frames === 60) {
      canvas.dataset.frameMs = (spent / frames).toFixed(2);
      spent = 0;
      frames = 0;
    }
  };

  const running = (): boolean =>
    visible && !document.hidden && !reduced.matches && !paused;

  const frame = (now: number): void => {
    raf = 0;
    if (last) {
      // A long gap (a slow frame, a stall) is not played back as a jump.
      time += Math.min(0.1, (now - last) / 1000);
    }
    last = now;
    render(time);
    schedule();
  };

  const schedule = (): void => {
    if (running()) {
      if (!raf) {
        raf = requestAnimationFrame(frame);
      }
      return;
    }
    if (raf) {
      cancelAnimationFrame(raf);
      raf = 0;
    }
    last = 0;
  };

  // Draws once when nothing is animating, so a still stays current.
  const repaint = (): void => {
    if (!running()) {
      render(time);
    }
  };

  const resize = (width: number, height: number): void => {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.max(1, Math.round(width * dpr));
    const h = Math.max(1, Math.round(height * dpr));
    if (w !== canvas.width || h !== canvas.height || !sized) {
      canvas.width = w;
      canvas.height = h;
      renderer.resize(width, height, dpr);
      sized = true;
      repaint();
    }
  };

  const ro = new ResizeObserver((entries) => {
    const box = entries[entries.length - 1].contentRect;
    resize(box.width, box.height);
  });
  ro.observe(canvas);

  const io = new IntersectionObserver((entries) => {
    visible = entries[entries.length - 1].isIntersecting;
    schedule();
  }, {rootMargin: '64px'});
  io.observe(canvas);

  // Docusaurus switches theme with data-theme on <html>.
  const mo = new MutationObserver(() => {
    colors = readColors(canvas, opts);
    repaint();
  });
  mo.observe(document.documentElement, {
    attributes: true,
    attributeFilter: ['data-theme', 'class'],
  });

  const onVisibility = (): void => schedule();
  const onMotion = (): void => {
    if (reduced.matches) {
      time = opts.stillTime ?? time;
    }
    schedule();
    repaint();
  };
  document.addEventListener('visibilitychange', onVisibility);
  reduced.addEventListener('change', onMotion);

  return {
    stop(): void {
      if (raf) {
        cancelAnimationFrame(raf);
        raf = 0;
      }
      ro.disconnect();
      io.disconnect();
      mo.disconnect();
      document.removeEventListener('visibilitychange', onVisibility);
      reduced.removeEventListener('change', onMotion);
    },
    play(): void {
      paused = false;
      schedule();
    },
    pause(): void {
      paused = true;
      schedule();
    },
    seek(t: number): void {
      time = t;
      last = 0;
      repaint();
    },
    time: () => time,
    playing: () => !paused,
  };
}

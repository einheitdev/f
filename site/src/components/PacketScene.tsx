import React, {useEffect, useMemo, useRef, useState} from 'react';
import clsx from 'clsx';
import Link from '@docusaurus/Link';
import {fwlTokens, yamlTokens} from '@site/src/components/tokens';
import {drive, type Player} from '@site/src/components/packets/driver';
import {
  decisions, nextStop, sceneRenderer, type Active, type Scene,
  type SceneView,
} from '@site/src/components/packets/scene';

const VERDICT: Record<Active['verdict'], string> = {
  pass: 'allow',
  drop: 'drop',
  next: 'then',
};

// True while the visitor prefers reduced motion, following changes.
function useReducedMotion(): boolean {
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const update = (): void => setReduced(mq.matches);
    update();
    mq.addEventListener('change', update);
    return () => mq.removeEventListener('change', update);
  }, []);
  return reduced;
}

// The transport's icons, drawn: Plex has no such glyphs.
function Icon({name}: {name: 'play' | 'pause' | 'restart' | 'step'}):
    React.ReactElement {
  const paths = {
    play: <path d="M4 2.5v11l9-5.5z" fill="currentColor" />,
    pause: <path d="M4 3h3v10H4zM9 3h3v10H9z" fill="currentColor" />,
    restart: (
      <>
        <path d="M3.5 8a4.5 4.5 0 1 0 1.4-3.3" fill="none"
              stroke="currentColor" strokeWidth="1.6" />
        <path d="M3 2.5v3.5h3.5z" fill="currentColor" />
      </>
    ),
    step: <path d="M3 3v10l7-5zM11 3h2v10h-2z" fill="currentColor" />,
  };
  return (
    <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"
         focusable="false">
      {paths[name]}
    </svg>
  );
}

/**
 * A scene: its FWL as text beside packets that act it out, with the
 * lines of the rule deciding at the gate lit in step, a timeline of the
 * loop with a tick at each packet's decision, and controls to pause,
 * restart and step from one decision to the next. With reduced motion
 * the scene is a still, its deciding line lit, and stepping shows the
 * next still.
 */
export default function PacketScene({scene}: {
  scene: Scene;
}): React.ReactElement {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const timelineRef = useRef<HTMLDivElement>(null);
  const player = useRef<Player | null>(null);
  const reduced = useReducedMotion();
  const [playing, setPlaying] = useState(true);
  const [view, setView] = useState<SceneView>({
    active: null, allowed: 0, dropped: 0,
  });
  const ticks = useMemo(() => decisions(scene), [scene]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) {
      return undefined;
    }
    setView({active: null, allowed: 0, dropped: 0});
    setPlaying(true);
    const onFrame = (t: number): void => {
      const tau = ((t % scene.period) + scene.period) % scene.period;
      timelineRef.current?.style.setProperty(
        '--e-at', (tau / scene.period).toFixed(4));
    };
    const p = drive(canvas, sceneRenderer(scene, setView), {
      stillTime: scene.still, startTime: scene.still, paperVar: '--e-paper',
      onFrame,
    });
    player.current = p;
    return () => {
      p.stop();
      player.current = null;
    };
  }, [scene]);

  const toggle = (): void => {
    const p = player.current;
    if (!p) {
      return;
    }
    if (p.playing()) {
      p.pause();
      setPlaying(false);
    } else {
      p.play();
      setPlaying(true);
    }
  };
  const restart = (): void => {
    const p = player.current;
    if (!p) {
      return;
    }
    if (reduced) {
      p.seek(ticks[0].t);
      return;
    }
    p.seek(0);
    p.play();
    setPlaying(true);
  };
  const step = (): void => {
    const p = player.current;
    if (!p) {
      return;
    }
    p.pause();
    setPlaying(false);
    p.seek(nextStop(scene, p.time()));
  };

  const active = view.active;
  const lit = new Set(active?.lines ?? []);
  const lastLit = active?.lines[active.lines.length - 1] ?? -1;
  const tokens = scene.lang === 'fwl' ? fwlTokens : yamlTokens;
  const moving = playing && !reduced;
  return (
    <figure className="e-scene">
      <div className="e-scene__player">
        <div className="e-scene__head">
          <span className="e-scene__file">{scene.file}</span>
          <span className="e-scene__lang">
            {scene.lang === 'fwl' ? 'FWL' : 'YAML'}
          </span>
          <div className="e-scene__timeline" ref={timelineRef}
               aria-hidden="true">
            <span className="e-scene__track" />
            {ticks.map((d) => (
              <span key={d.packet}
                    className={clsx('e-scene__tick',
                                    d.verdict === 'drop' && 'is-drop')}
                    style={{left: `${(d.t / scene.period) * 100}%`}} />
            ))}
            <span className="e-scene__playhead" />
          </div>
          <div className="e-scene__controls" role="group"
               aria-label={`Animation of ${scene.file}`}>
            <button type="button" className="e-scene__button"
                    aria-label="Restart" title="Restart" onClick={restart}>
              <Icon name="restart" />
            </button>
            <button type="button" className="e-scene__button"
                    aria-label={moving ? 'Pause' : 'Play'}
                    disabled={reduced}
                    title={reduced ? 'Motion is reduced: step instead'
                      : moving ? 'Pause' : 'Play'}
                    onClick={toggle}>
              <Icon name={moving ? 'pause' : 'play'} />
            </button>
            <button type="button" className="e-scene__button"
                    aria-label="Step to the next packet"
                    title="Step to the next packet" onClick={step}>
              <Icon name="step" />
            </button>
          </div>
        </div>
        <div className="e-scene__body">
          <div className="e-scene__read">
            <pre className="e-scene__code">
              {scene.lines.map((line, i) => (
                <div key={i} className={clsx(
                  'e-scene__line',
                  lit.has(i) && 'is-lit',
                  lit.has(i) && active && `is-${active.verdict}`,
                )}>
                  <span className="e-scene__num" aria-hidden="true">
                    {i + 1}
                  </span>
                  <span className="e-scene__text">
                    {tokens(line).map(([cls, text], j) => (
                      cls ? <span key={j} className={cls}>{text}</span>
                        : <React.Fragment key={j}>{text}</React.Fragment>
                    ))}
                    {line === '' && '\n'}
                    {i === lastLit && active && (
                      <span className={clsx('e-scene__chip',
                                            `is-${active.verdict}`)}
                            aria-hidden="true">
                        {VERDICT[active.verdict]}
                      </span>
                    )}
                  </span>
                </div>
              ))}
            </pre>
            <div className="e-scene__status"
                 aria-live={moving ? 'off' : 'polite'}>
              <span className={clsx('e-scene__verdict',
                                    active && `is-${active.verdict}`)}>
                {active ? VERDICT[active.verdict] : 'idle'}
              </span>
              <span className="e-scene__note">
                {active?.note ?? 'waiting for the next packet'}
              </span>
              <span className="e-scene__tally">
                <span>allowed <b>{view.allowed}</b></span>
                <span className={clsx(view.dropped > 0 && 'is-drop')}>
                  dropped <b>{view.dropped}</b>
                </span>
              </span>
            </div>
          </div>
          <div className="e-scene__stage">
            <canvas ref={canvasRef} className="e-scene__canvas"
                    aria-hidden="true" />
          </div>
        </div>
      </div>
      <figcaption className="e-scene__caption">
        {scene.caption}{' '}
        <Link to={scene.doc}>{scene.docLabel}</Link>.
      </figcaption>
    </figure>
  );
}

/**
 * Several scenes, one shown at a time, chosen with a segmented control
 * of tabs (arrow keys, Home and End move between them).
 */
export function SceneTabs({scenes, label}: {
  scenes: Scene[];
  label: string;
}): React.ReactElement {
  const [index, setIndex] = useState(0);
  const tabs = useRef<(HTMLButtonElement | null)[]>([]);
  const choose = (i: number): void => {
    const n = (i + scenes.length) % scenes.length;
    setIndex(n);
    tabs.current[n]?.focus();
  };
  const onKey = (e: React.KeyboardEvent): void => {
    const moves: Record<string, number> = {
      ArrowRight: index + 1, ArrowDown: index + 1, ArrowLeft: index - 1,
      ArrowUp: index - 1, Home: 0, End: scenes.length - 1,
    };
    if (e.key in moves) {
      e.preventDefault();
      choose(moves[e.key]);
    }
  };
  const scene = scenes[index];
  return (
    <div className="e-scenes">
      <div className="e-scenes__tabs" role="tablist" aria-label={label}
           onKeyDown={onKey}>
        {scenes.map((s, i) => (
          <button key={s.id} type="button" role="tab"
                  id={`scene-tab-${s.id}`}
                  aria-selected={i === index}
                  aria-controls={`scene-${s.id}`}
                  tabIndex={i === index ? 0 : -1}
                  ref={(el) => {
                    tabs.current[i] = el;
                  }}
                  className={clsx('e-scenes__tab',
                                  i === index && 'is-on')}
                  onClick={() => setIndex(i)}>
            <span className="e-scenes__title">{s.title}</span>
            <span className="e-scenes__topic">{s.topic}</span>
          </button>
        ))}
      </div>
      <div role="tabpanel" id={`scene-${scene.id}`}
           aria-labelledby={`scene-tab-${scene.id}`}>
        <PacketScene key={scene.id} scene={scene} />
      </div>
    </div>
  );
}

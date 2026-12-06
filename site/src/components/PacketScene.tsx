import React, {useEffect, useRef, useState} from 'react';
import clsx from 'clsx';
import Link from '@docusaurus/Link';
import {fwlTokens, yamlTokens} from '@site/src/components/Brand';
import {drive} from '@site/src/components/packets/driver';
import {
  sceneRenderer, type Active, type Scene,
} from '@site/src/components/packets/scene';

const VERDICT: Record<Active['verdict'], string> = {
  pass: 'allow',
  drop: 'drop',
  next: 'then',
};

/**
 * A scene: its FWL as text beside packets that act it out, with the
 * lines of the rule deciding at the gate lit in step, and a caption
 * saying what happens. With reduced motion the scene is a still, its
 * deciding line lit.
 */
export default function PacketScene({scene}: {
  scene: Scene;
}): React.ReactElement {
  const ref = useRef<HTMLCanvasElement>(null);
  const [active, setActive] = useState<Active | null>(null);
  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) {
      return undefined;
    }
    setActive(null);
    return drive(canvas, sceneRenderer(scene, setActive), {
      stillTime: scene.still, startTime: scene.still,
    });
  }, [scene]);
  const lit = new Set(active?.lines ?? []);
  const tokens = scene.lang === 'fwl' ? fwlTokens : yamlTokens;
  return (
    <figure className="e-scene">
      <div className="e-panel e-scene__code">
        <div className="e-panel__bar">
          <span>{scene.file}</span>
          <span className="e-panel__tag">FWL</span>
        </div>
        <pre className="e-panel__body e-scene__body">
          {scene.lines.map((line, i) => (
            <div key={i} className={clsx(
              'e-scene__line',
              lit.has(i) && 'is-lit',
              lit.has(i) && active && `is-${active.verdict}`,
            )}>
              {tokens(line).map(([cls, text], j) => (
                cls ? <span key={j} className={cls}>{text}</span>
                  : <React.Fragment key={j}>{text}</React.Fragment>
              ))}
              {line === '' && '\n'}
            </div>
          ))}
        </pre>
        <div className="e-scene__status" aria-hidden="true">
          {active ? (
            <>
              <span className={clsx('e-scene__verdict',
                                    `is-${active.verdict}`)}>
                {VERDICT[active.verdict]}
              </span>
              <span>{active.note}</span>
            </>
          ) : <span>&nbsp;</span>}
        </div>
      </div>
      <div className="e-scene__stage">
        <canvas ref={ref} className="e-scene__canvas" aria-hidden="true" />
      </div>
      <figcaption className="e-scene__caption">
        {scene.caption}{' '}
        <Link to={scene.doc}>{scene.docLabel}</Link>.
      </figcaption>
    </figure>
  );
}

/**
 * Several scenes, one shown at a time, chosen with tabs.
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
    if (e.key === 'ArrowRight') {
      choose(index + 1);
    } else if (e.key === 'ArrowLeft') {
      choose(index - 1);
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
            {s.title}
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

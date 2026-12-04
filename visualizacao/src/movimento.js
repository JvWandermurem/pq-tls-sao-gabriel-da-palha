// Animações com propósito, sem bibliotecas: contagem dos números e revelação ao entrar na tela.
// Tudo respeita prefers-reduced-motion (sem animação: valor final imediatamente).
import { useEffect, useRef, useState } from 'react';

export function reduzMovimento() {
  return typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
}

// Conta de 0 até `alvo` em `duracao` ms (easing de saída).
export function useContagem(alvo, duracao = 900) {
  const [valor, setValor] = useState(() => (reduzMovimento() ? alvo : 0));
  const anterior = useRef(0);
  useEffect(() => {
    if (reduzMovimento()) {
      setValor(alvo);
      anterior.current = alvo;
      return undefined;
    }
    const inicio = performance.now();
    const de = anterior.current;
    let quadro;
    const passo = (t) => {
      const p = Math.min(1, (t - inicio) / duracao);
      const e = 1 - Math.pow(1 - p, 3);
      setValor(de + (alvo - de) * e);
      if (p < 1) quadro = requestAnimationFrame(passo);
      else anterior.current = alvo;
    };
    quadro = requestAnimationFrame(passo);
    return () => cancelAnimationFrame(quadro);
  }, [alvo, duracao]);
  return valor;
}

// Marca o elemento como visível na primeira vez que ele entra na tela.
export function useRevelar(limiar = 0.15) {
  const ref = useRef(null);
  const [visivel, setVisivel] = useState(() => reduzMovimento() || typeof IntersectionObserver === 'undefined');
  useEffect(() => {
    if (visivel || !ref.current) return undefined;
    const obs = new IntersectionObserver(
      (entradas) => {
        if (entradas.some((e) => e.isIntersecting)) {
          setVisivel(true);
          obs.disconnect();
        }
      },
      { threshold: limiar },
    );
    obs.observe(ref.current);
    return () => obs.disconnect();
  }, [visivel, limiar]);
  return [ref, visivel];
}

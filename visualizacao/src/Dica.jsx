// Dica flutuante única: qualquer elemento com data-dica mostra o texto ao passar o mouse ou focar.
import { useEffect, useState } from 'react';

export default function DicaFlutuante() {
  const [dica, setDica] = useState(null);

  useEffect(() => {
    const mostrar = (e) => {
      const alvo = e.target.closest?.('[data-dica]');
      if (!alvo) return;
      const r = alvo.getBoundingClientRect();
      const x = e.type === 'mouseover' ? e.clientX : r.left + r.width / 2;
      setDica({ texto: alvo.getAttribute('data-dica'), x, y: r.top });
    };
    const mover = (e) => {
      const alvo = e.target.closest?.('[data-dica]');
      if (!alvo) return;
      setDica((d) => (d ? { ...d, x: e.clientX } : d));
    };
    const esconder = (e) => {
      const alvo = e.target.closest?.('[data-dica]');
      if (alvo && e.relatedTarget && alvo.contains(e.relatedTarget)) return;
      setDica(null);
    };
    const tecla = (e) => e.key === 'Escape' && setDica(null);
    document.addEventListener('mouseover', mostrar);
    document.addEventListener('mousemove', mover);
    document.addEventListener('mouseout', esconder);
    document.addEventListener('focusin', mostrar);
    document.addEventListener('focusout', esconder);
    document.addEventListener('keydown', tecla);
    const rolar = () => setDica(null);
    window.addEventListener('scroll', rolar, { passive: true });
    return () => {
      document.removeEventListener('mouseover', mostrar);
      document.removeEventListener('mousemove', mover);
      document.removeEventListener('mouseout', esconder);
      document.removeEventListener('focusin', mostrar);
      document.removeEventListener('focusout', esconder);
      document.removeEventListener('keydown', tecla);
      window.removeEventListener('scroll', rolar);
    };
  }, []);

  if (!dica) return null;
  const largura = 280;
  const left = Math.min(Math.max(8, dica.x - largura / 2), window.innerWidth - largura - 8);
  const acima = dica.y > 90;
  return (
    <div
      className="dica"
      role="tooltip"
      style={{ left, maxWidth: largura, top: acima ? dica.y - 8 : dica.y + 28, transform: acima ? 'translateY(-100%)' : 'none' }}
    >
      {dica.texto}
    </div>
  );
}

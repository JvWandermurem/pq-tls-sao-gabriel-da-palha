import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.jsx';
import './estilos.css';

// Aplica o tema salvo antes do primeiro desenho, para não piscar.
try {
  const tema = localStorage.getItem('tema');
  if (tema === 'light' || tema === 'dark') document.documentElement.setAttribute('data-theme', tema);
} catch {
  /* sem armazenamento: segue o sistema */
}

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
// Fontes locais (sem CDN): serifada para títulos e números, sans para texto, mono para valores técnicos.
import '@fontsource/source-serif-4/latin-400.css';
import '@fontsource/source-serif-4/latin-600.css';
import '@fontsource/source-serif-4/latin-400-italic.css';
import '@fontsource/ibm-plex-sans/latin-400.css';
import '@fontsource/ibm-plex-sans/latin-500.css';
import '@fontsource/ibm-plex-sans/latin-600.css';
import '@fontsource/ibm-plex-sans/latin-400-italic.css';
import '@fontsource/ibm-plex-mono/latin-400.css';
import '@fontsource/ibm-plex-mono/latin-500.css';
import App from './App.jsx';
import './estilos.css';

// Aplica o tema antes do primeiro desenho, para não piscar.
try {
  const daUrl = new URLSearchParams(window.location.search).get('tema');
  const tema = daUrl === 'claro' ? 'light' : daUrl === 'escuro' ? 'dark' : localStorage.getItem('tema');
  if (tema === 'light' || tema === 'dark') document.documentElement.setAttribute('data-theme', tema);
} catch {
  /* sem armazenamento: segue o sistema */
}

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

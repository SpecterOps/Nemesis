import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import { reloadOnPreloadError } from './utils/chunkReload';
import './index.css';

reloadOnPreloadError();

const root = document.getElementById('root');
if (!root) throw new Error('index.html has no #root element to render the app into');

ReactDOM.createRoot(root).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);

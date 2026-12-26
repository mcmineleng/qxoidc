import { render } from 'solid-js/web';
import { Router } from '@solidjs/router';
import App from './components/App';
import './styles.css';

const root = document.getElementById('root');
if (root) { render(() => <Router><App /></Router>, root); }

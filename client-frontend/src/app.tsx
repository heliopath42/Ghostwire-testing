import React from 'react';
import { BrowserRouter } from 'react-router-dom';
import { Layout } from './components/layout';
import { AuthProvider } from './auth';

function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Layout />
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
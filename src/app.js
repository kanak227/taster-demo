const express = require('express');

function createApp() {
  const app = express();
  const todos = new Map([[1, 'Try Taster']]);
  let nextId = 2;

  app.use(express.json());

  app.get('/todos', (req, res) => {
    res.json([...todos].map(([id, title]) => ({ id, title })));
  });

  app.post('/todos', (req, res) => {
    const id = nextId++;
    todos.set(id, String(req.body.title));
    res.status(201).json({ id, title: todos.get(id) });
  });

  app.delete('/todos/:id', (req, res) => {
    res.sendStatus(todos.delete(Number(req.params.id)) ? 204 : 404);
  });

  app.get('/{*path}', (req, res) => {
    res.status(404).json({ error: 'not found' });
  });

  return app;
}

module.exports = { createApp };

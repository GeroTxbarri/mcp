require('dotenv').config();

const mongoose = require('mongoose');

mongoose.connect(process.env.MONGODB_URI)
  .then(() => {
    console.log('Conectado a Mongo correctamente');
    process.exit(0);
  })
  .catch((err) => {
    console.error('Error al conectar:', err.message);
    process.exit(1);
  });
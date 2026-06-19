const mongoose = require('mongoose');

const ClientSchema = new mongoose.Schema(
  {
    client_Id: { type: String, required: true, unique: true },
    client_secret: { type: String, default: null },
    redirect_uris:{ type: [String], required: true },
    client_name:{ type: String, default: 'Cliente sin nombre'},
    token_endpoint_auth_method: { type: String, default: 'none'},
  },
  { timestamps: { createdAt: 'created_at', updatedAt: false }}
);

module.exports = mongoose.model('Client', ClientSchema);
const mongoose = require('mongoose');

const AuthorizationCodeSchema = new mongoose.Schema({
  code: { type: String, required: true, unique: true },
  client_id: { type: String, required: true },
  redirect_uri: { type: String, required: true },
  code_challenge: { type: String, required: true },
  code_challenge_method: { type: String, required: true },
  scope: { type: String, default: '' },
  resource: { type: String, default: '' },
  userId: { type: String, required: true },
  used: { type: Boolean, default: false },
  expiresAt: { type: Date, required: true, expires: 0 },
});

module.exports = mongoose.model('AuthorizationCode', AuthorizationCodeSchema);
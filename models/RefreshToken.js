const mongoose = require('mongoose');

const RefreshTokenSchema = new mongoose.Schema(
  {
    token: { type: String, required: true, unique: true },
    client_id: { type: String, required: true },
    userId: { type: String, required: true},
    scope: { type: String, default: '' },
    resource: { type: String, default: '' },
  },
  {timestamps: { createdAt: 'created_at', updatedAt: false }}
);

module.exports = mongoose.model('RefreshToken', RefreshTokenSchema);
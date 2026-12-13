const mongoose = require("mongoose");

// We never store the raw refresh token — only a SHA-256 hash of it.
// `revoked` + `replacedByHash` let us detect token reuse (theft signal):
// if a token that was already rotated-out gets presented again, we know
// it was stolen and can kill the whole token family.
const refreshTokenSchema = new mongoose.Schema(
  {
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
    tokenHash: { type: String, required: true, unique: true },
    familyId: { type: String, required: true, index: true }, // shared across a rotation chain
    expiresAt: { type: Date, required: true },
    revoked: { type: Boolean, default: false },
    replacedByHash: { type: String, default: null },
  },
  { timestamps: true }
);

// Mongo TTL index — auto-deletes expired docs so the collection doesn't grow forever
refreshTokenSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model("RefreshToken", refreshTokenSchema);

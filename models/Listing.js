const mongoose = require("mongoose");

const listingSchema = new mongoose.Schema(
  {
    owner: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
    title: { type: String, required: true, trim: true },
    street: { type: String, required: true, trim: true },
    city: { type: String, required: true, trim: true },
    state: { type: String, required: true, trim: true },
    zipCode: { type: String, required: true, trim: true },
    pricePerNight: { type: Number, required: true, min: 1 },
    availableFrom: { type: String, required: true }, // yyyy-mm-dd
    availableTo: { type: String, required: true }, // yyyy-mm-dd
    image: { type: String, required: true }, // resized data URL sent by the browser
    status: { type: String, enum: ["Active", "Inactive"], default: "Active" },
  },
  { timestamps: true },
);

module.exports = mongoose.model("Listing", listingSchema);

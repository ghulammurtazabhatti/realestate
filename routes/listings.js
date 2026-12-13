const express = require("express");
const mongoose = require("mongoose");
const requireAuth = require("../middleware/auth");
const Listing = require("../models/Listing");
const User = require("../models/User");

const router = express.Router();

const TEXT_FIELDS = ["title", "street", "city", "state", "zipCode"];
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const IMAGE = /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/;
const MAX_IMAGE_LENGTH = 3 * 1024 * 1024;

// Express 4 does not catch errors thrown by async handlers
const handle = (fn) => async (req, res) => {
  try {
    await fn(req, res);
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Server error" });
  }
};

async function requireHost(req, res, next) {
  try {
    const user = await User.findById(req.userId);
    if (user?.Role !== "Host") {
      return res.status(403).json({ message: "Only hosts can manage listings" });
    }
    next();
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Server error" });
  }
}

function validate(body) {
  for (const field of TEXT_FIELDS) {
    if (typeof body[field] !== "string" || !body[field].trim()) {
      return `${field} is required`;
    }
  }
  if (!(Number(body.pricePerNight) > 0)) return "Price must be a number above 0";
  if (!DATE.test(body.availableFrom) || !DATE.test(body.availableTo)) {
    return "Availability dates are required";
  }
  if (body.availableTo <= body.availableFrom) {
    return "The end date must be after the start date";
  }
  if (typeof body.image !== "string" || !IMAGE.test(body.image)) {
    return "A JPG, PNG or WebP photo is required";
  }
  if (body.image.length > MAX_IMAGE_LENGTH) return "The photo is too large";
  return null;
}

// ---------- PUBLIC: what guests see ----------
router.get(
  "/",
  handle(async (req, res) => {
    const listings = await Listing.find({ status: "Active" })
      .select("-owner")
      .sort({ createdAt: -1 });
    res.json({ listings });
  }),
);

// ---------- HOST: own listings (must stay above "/:id") ----------
router.get(
  "/mine",
  requireAuth,
  requireHost,
  handle(async (req, res) => {
    const listings = await Listing.find({ owner: req.userId })
      .select("-image")
      .sort({ createdAt: -1 });
    res.json({ listings });
  }),
);

router.get(
  "/:id",
  handle(async (req, res) => {
    const listing = mongoose.isValidObjectId(req.params.id)
      ? await Listing.findOne({ _id: req.params.id, status: "Active" }).select("-owner")
      : null;
    if (!listing) return res.status(404).json({ message: "Listing not found" });
    res.json({ listing });
  }),
);

router.post(
  "/",
  requireAuth,
  requireHost,
  handle(async (req, res) => {
    const error = validate(req.body);
    if (error) return res.status(400).json({ message: error });

    const { title, street, city, state, zipCode, availableFrom, availableTo, image } = req.body;
    const listing = await Listing.create({
      owner: req.userId, // never taken from the request body
      title,
      street,
      city,
      state,
      zipCode,
      pricePerNight: Number(req.body.pricePerNight),
      availableFrom,
      availableTo,
      image,
    });
    res.status(201).json({ listing });
  }),
);

// Filtering by owner means a host can only change their own listings
router.patch(
  "/:id/status",
  requireAuth,
  requireHost,
  handle(async (req, res) => {
    const { status } = req.body;
    if (!["Active", "Inactive"].includes(status)) {
      return res.status(400).json({ message: "Invalid status" });
    }
    const listing = mongoose.isValidObjectId(req.params.id)
      ? await Listing.findOneAndUpdate(
          { _id: req.params.id, owner: req.userId },
          { status },
          { new: true },
        ).select("-image")
      : null;
    if (!listing) return res.status(404).json({ message: "Listing not found" });
    res.json({ listing });
  }),
);

router.delete(
  "/:id",
  requireAuth,
  requireHost,
  handle(async (req, res) => {
    const listing = mongoose.isValidObjectId(req.params.id)
      ? await Listing.findOneAndDelete({ _id: req.params.id, owner: req.userId })
      : null;
    if (!listing) return res.status(404).json({ message: "Listing not found" });
    res.json({ message: "Listing deleted" });
  }),
);

module.exports = router;

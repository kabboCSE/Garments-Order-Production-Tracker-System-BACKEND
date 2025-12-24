require("dotenv").config();
const express = require("express");
const cors = require("cors");
const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");
const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);
const admin = require("firebase-admin");
const port = process.env.PORT || 3000;

const decoded = Buffer.from(process.env.FB_SERVICE_KEY, "base64").toString(
  "utf-8"
);
const serviceAccount = JSON.parse(decoded);
admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
});

const app = express();

// middleware
app.use(
  cors({
    origin: [process.env.CLIENT_DOMAIN],
    credentials: true,
    optionSuccessStatus: 200,
  })
);
app.use(express.json());

// jwt middlewares
const verifyJWT = async (req, res, next) => {
  const token = req?.headers?.authorization?.split(" ")[1];
  if (!token) return res.status(401).send({ message: "Unauthorized Access!" });
  try {
    const decoded = await admin.auth().verifyIdToken(token);
    req.tokenEmail = decoded.email;
    next();
  } catch (err) {
    console.log(err);
    return res.status(401).send({ message: "Unauthorized Access!", err });
  }
};

// Create a MongoClient
const client = new MongoClient(process.env.MONGODB_URI, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

async function run() {
  try {
    const db = client.db("GarmentsDB");

    // Collections
    const usersCollection = db.collection("users");
    const productsCollection = db.collection("products");
    const ordersCollection = db.collection("orders");
    const trackingCollection = db.collection("tracking");

    // Role middlewares
    const verifyADMIN = async (req, res, next) => {
      const email = req.tokenEmail;
      const user = await usersCollection.findOne({ email });
      if (user?.role !== "admin")
        return res
          .status(403)
          .send({ message: "Admin only Actions!", role: user?.role });
      next();
    };

    const verifyMANAGER = async (req, res, next) => {
      const email = req.tokenEmail;
      const user = await usersCollection.findOne({ email });
      if (user?.role !== "manager")
        return res
          .status(403)
          .send({ message: "Manager only Actions!", role: user?.role });
      if (user?.status === "suspended")
        return res.status(403).send({ message: "Your account is suspended!" });
      next();
    };

    const verifyBUYER = async (req, res, next) => {
      const email = req.tokenEmail;
      const user = await usersCollection.findOne({ email });
      if (user?.role !== "buyer")
        return res
          .status(403)
          .send({ message: "Buyer only Actions!", role: user?.role });
      if (user?.status === "suspended")
        return res
          .status(403)
          .send({ message: "Your account is suspended!", suspended: true });
      next();
    };

    // ==================== USER APIs ====================

    // Register/Create User
    app.post("/users", async (req, res) => {
      const user = req.body;
      const existingUser = await usersCollection.findOne({ email: user.email });
      if (existingUser) {
        return res.send({ message: "User already exists", insertedId: null });
      }
      const result = await usersCollection.insertOne({
        ...user,
        createdAt: new Date(),
      });
      res.send(result);
    });

    // Get user by email
    app.get("/users/:email", verifyJWT, async (req, res) => {
      const email = req.params.email;
      if (email !== req.tokenEmail) {
        return res.status(403).send({ message: "Forbidden access" });
      }
      const user = await usersCollection.findOne({ email });
      res.send(user);
    });

    // Get all users (Admin only)
    app.get("/users", verifyJWT, verifyADMIN, async (req, res) => {
      const { search } = req.query;
      let query = {};
      if (search) {
        query = {
          $or: [
            { name: { $regex: search, $options: "i" } },
            { email: { $regex: search, $options: "i" } },
          ],
        };
      }
      const users = await usersCollection.find(query).toArray();
      res.send(users);
    });

    // Update user role/status (Admin only)
    app.patch("/users/:id", verifyJWT, verifyADMIN, async (req, res) => {
      const id = req.params.id;
      const updateData = req.body;
      const result = await usersCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { ...updateData, updatedAt: new Date() } }
      );
      res.send(result);
    });

    // Suspend user with reason
    app.patch(
      "/users/suspend/:id",
      verifyJWT,
      verifyADMIN,
      async (req, res) => {
        const id = req.params.id;
        const { suspendReason } = req.body;
        const result = await usersCollection.updateOne(
          { _id: new ObjectId(id) },
          {
            $set: {
              status: "suspended",
              suspendReason,
              suspendedAt: new Date(),
            },
          }
        );
        res.send(result);
      }
    );

    // ==================== PRODUCT APIs ====================

    // Add Product (Manager only)
    app.post("/products", verifyJWT, verifyMANAGER, async (req, res) => {
      const product = req.body;
      const result = await productsCollection.insertOne({
        ...product,
        createdBy: req.tokenEmail,
        createdAt: new Date(),
        showOnHome: false,
      });
      res.send(result);
    });

    // Get all products (Public)
    app.get("/products", async (req, res) => {
      const { search, category } = req.query;
      let query = {};
      if (search) {
        query.name = { $regex: search, $options: "i" };
      }
      if (category) {
        query.category = category;
      }
      const products = await productsCollection.find(query).toArray();
      res.send(products);
    });

    // Get home products (limit 6, showOnHome = true)
    app.get("/products/home", async (req, res) => {
      const products = await productsCollection
        .find({ showOnHome: true })
        .limit(6)
        .toArray();
      res.send(products);
    });

    // Get products by manager email
    app.get(
      "/products/manager/:email",
      verifyJWT,
      verifyMANAGER,
      async (req, res) => {
        const email = req.params.email;
        if (email !== req.tokenEmail) {
          return res.status(403).send({ message: "Forbidden access" });
        }
        const products = await productsCollection
          .find({ createdBy: email })
          .toArray();
        res.send(products);
      }
    );

    // Get single product
    app.get("/products/:id", async (req, res) => {
      const id = req.params.id;
      const product = await productsCollection.findOne({
        _id: new ObjectId(id),
      });
      res.send(product);
    });

    // Update product
    app.patch("/products/:id", verifyJWT, async (req, res) => {
      const id = req.params.id;
      const updateData = req.body;
      const result = await productsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { ...updateData, updatedAt: new Date() } }
      );
      res.send(result);
    });

    // Delete product
    app.delete("/products/:id", verifyJWT, async (req, res) => {
      const id = req.params.id;
      const result = await productsCollection.deleteOne({
        _id: new ObjectId(id),
      });
      res.send(result);
    });

    // Toggle show on home (Admin only)
    app.patch(
      "/products/toggle-home/:id",
      verifyJWT,
      verifyADMIN,
      async (req, res) => {
        const id = req.params.id;
        const product = await productsCollection.findOne({
          _id: new ObjectId(id),
        });
        const result = await productsCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: { showOnHome: !product.showOnHome } }
        );
        res.send(result);
      }
    );

    // ==================== ORDER APIs ====================

    // Create Order (Buyer only)
    app.post("/orders", verifyJWT, verifyBUYER, async (req, res) => {
      const order = req.body;
      const product = await productsCollection.findOne({
        _id: new ObjectId(order.productId),
      });

      if (!product) {
        return res.status(404).send({ message: "Product not found" });
      }

      if (order.quantity > product.quantity) {
        return res.status(400).send({ message: "Insufficient quantity" });
      }

      if (order.quantity < product.minimumOrder) {
        return res
          .status(400)
          .send({ message: "Below minimum order quantity" });
      }

      const result = await ordersCollection.insertOne({
        ...order,
        productName: product.name,
        productImage: product.images[0],
        category: product.category,
        managerId: product.createdBy,
        status: "pending",
        orderDate: new Date(),
      });
      res.send(result);
    });

    // Get orders by buyer email
    app.get(
      "/orders/buyer/:email",
      verifyJWT,
      verifyBUYER,
      async (req, res) => {
        const email = req.params.email;
        if (email !== req.tokenEmail) {
          return res.status(403).send({ message: "Forbidden access" });
        }
        const orders = await ordersCollection.find({ email }).toArray();
        res.send(orders);
      }
    );

    // Get pending orders (Manager only)
    app.get("/orders/pending", verifyJWT, verifyMANAGER, async (req, res) => {
      const orders = await ordersCollection
        .find({ status: "pending", managerId: req.tokenEmail })
        .toArray();
      res.send(orders);
    });

    // Get approved orders (Manager only)
    app.get("/orders/approved", verifyJWT, verifyMANAGER, async (req, res) => {
      const orders = await ordersCollection
        .find({ status: "approved", managerId: req.tokenEmail })
        .toArray();
      res.send(orders);
    });

    // Get all orders (Admin only)
    app.get("/orders", verifyJWT, verifyADMIN, async (req, res) => {
      const { status, search } = req.query;
      let query = {};
      if (status) {
        query.status = status;
      }
      if (search) {
        query.$or = [
          { firstName: { $regex: search, $options: "i" } },
          { lastName: { $regex: search, $options: "i" } },
          { email: { $regex: search, $options: "i" } },
        ];
      }
      const orders = await ordersCollection.find(query).toArray();
      res.send(orders);
    });

    // Get single order
    app.get("/orders/:id", verifyJWT, async (req, res) => {
      const id = req.params.id;
      const order = await ordersCollection.findOne({ _id: new ObjectId(id) });
      res.send(order);
    });

    // payment endpoints
    app.post("/create-checkout-session", async (req, res) => {
      const paymentInfo = req.body;
      console.log(paymentInfo);

      const session = await stripe.checkout.sessions.create({
        line_items: [
          {
            price_data: {
              currency: "usd",
              product_data: {
                name: paymentInfo?.name,
                description: paymentInfo?.description,
                images: [paymentInfo.image],
              },
              unit_amount: paymentInfo?.price * 100,
            },
            quantity: paymentInfo?.quantity,
          },
        ],
        customer_email: paymentInfo?.customer?.email,

        mode: "payment",
        metadata: {
          plantId: paymentInfo?.plantId,
          customer: paymentInfo?.customer.email,
        },
        success_url: `${process.env.CLIENT_DOMAIN}/payment-success?session_id={CHECKOUT_SESSION_ID}`,
        cancel_url: `${process.env.CLIENT_DOMAIN}/plant/${paymentInfo?.plantId}`,
      });
      res.send({ url: session.url });
    });

    // app.post("/payment-success", async (req, res) => {
    //   const { sessionId } = req.body;
    //   const session = await stripe.checkout.sessions.retrieve(sessionId);
    //   const plant = await plantsCollection.findOne({
    //     _id: new ObjectId(session.metadata.plantId),
    //   });
    //   const order = await ordersCollection.findOne({
    //     transactionId: session.payment_intent,
    //   });

    //   if (session.status === "complete" && plant && !order) {
    //     // save order data in db
    //     const orderInfo = {
    //       plantId: session.metadata.plantId,
    //       transactionId: session.payment_intent,
    //       customer: session.metadata.customer,
    //       status: "pending",
    //       seller: plant.seller,
    //       name: plant.name,
    //       category: plant.category,
    //       quantity: 1,
    //       price: session.amount_total / 100,
    //       image: plant?.image,
    //     };
    //     const result = await ordersCollection.insertOne(orderInfo);
    //     // update plant quantity
    //     await plantsCollection.updateOne(
    //       {
    //         _id: new ObjectId(session.metadata.plantId),
    //       },
    //       { $inc: { quantity: -1 } }
    //     );

    //     return res.send({
    //       transactionId: session.payment_intent,
    //       orderId: result.insertedId,
    //     });
    //   }
    //   res.send(
    //     res.send({
    //       transactionId: session.payment_intent,
    //       orderId: order._id,
    //     })
    //   );
    // });

    app.post("/payment-success", async (req, res) => {
      try {
        const { sessionId } = req.body;

        if (!sessionId) {
          return res.status(400).send({ message: "sessionId missing" });
        }

        const session = await stripe.checkout.sessions.retrieve(sessionId);

        if (!session || !session.payment_intent) {
          return res.status(400).send({ message: "Invalid Stripe session" });
        }

        const plantId = session.metadata?.plantId;

        if (!plantId) {
          return res
            .status(400)
            .send({ message: "plantId missing in metadata" });
        }

        const plant = await productsCollection.findOne({
          _id: new ObjectId(plantId),
        });

        if (!plant) {
          return res.status(404).send({ message: "Plant not found" });
        }

        // 🔥 CHECK ORDER IN CORRECT COLLECTION
        const existingOrder = await ordersCollection.findOne({
          transactionId: session.payment_intent,
        });

        // ✅ If already exists
        if (existingOrder) {
          return res.send({
            transactionId: session.payment_intent,
            orderId: existingOrder._id,
          });
        }

        // ✅ Create new order
        if (session.status === "complete") {
          const orderInfo = {
            plantId,
            transactionId: session.payment_intent,
            customer: session.metadata.customer,
            status: "pending",
            seller: plant.seller,
            name: plant.name,
            category: plant.category,
            quantity: 1,
            price: session.amount_total / 100,
            image: plant.images?.[0] || plant.images[0],
          };

          const result = await ordersCollection.insertOne(orderInfo);

          await productsCollection.updateOne(
            { _id: new ObjectId(plantId) },
            { $inc: { quantity: -1 } }
          );

          return res.send({
            transactionId: session.payment_intent,
            orderId: result.insertedId,
          });
        }

        res.status(400).send({ message: "Payment not completed" });
      } catch (error) {
        console.error("PAYMENT SUCCESS ERROR:", error);
        res.status(500).send({ message: "Server error" });
      }
    });

    // get all orders for a customer by email
    app.get("/my-orders", verifyJWT, async (req, res) => {
      const email = req.params.email;

      const result = await ordersCollection
        .find({ customer: req.tokenEmail })
        .toArray();
      res.send(result);
    });

    // Approve order (Manager only)
    app.patch(
      "/orders/approve/:id",
      verifyJWT,
      verifyMANAGER,
      async (req, res) => {
        const id = req.params.id;
        const result = await ordersCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: { status: "approved", approvedAt: new Date() } }
        );
        res.send(result);
      }
    );

    // Reject order (Manager only)
    app.patch(
      "/orders/reject/:id",
      verifyJWT,
      verifyMANAGER,
      async (req, res) => {
        const id = req.params.id;
        const result = await ordersCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: { status: "rejected", rejectedAt: new Date() } }
        );
        res.send(result);
      }
    );

    // Cancel order (Buyer only - pending status)
    app.patch(
      "/my-orders/cancel/:id",
      verifyJWT,
      verifyBUYER,
      async (req, res) => {
        const id = req.params.id;
        const order = await ordersCollection.findOne({ _id: new ObjectId(id) });

        if (order.status !== "pending") {
          return res
            .status(400)
            .send({ message: "Only pending orders can be cancelled" });
        }

        const result = await ordersCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: { status: "cancelled", cancelledAt: new Date() } }
        );
        res.send(result);
      }
    );

    // ==================== TRACKING APIs ====================

    // Add tracking update (Manager only)
    app.post("/tracking", verifyJWT, verifyMANAGER, async (req, res) => {
      const tracking = req.body;
      const result = await trackingCollection.insertOne({
        ...tracking,
        createdAt: new Date(),
      });

      // Update order with latest tracking info
      await ordersCollection.updateOne(
        { _id: new ObjectId(tracking.orderId) },
        { $set: { latestTracking: tracking.status, lastUpdated: new Date() } }
      );

      res.send(result);
    });

    // Get tracking by order ID
    app.get("/tracking/:orderId", verifyJWT, async (req, res) => {
      const orderId = req.params.orderId;
      const tracking = await trackingCollection
        .find({ orderId })
        .sort({ createdAt: -1 })
        .toArray();
      res.send(tracking);
    });

    // ==================== PAYMENT APIs ====================

    app.post("/create-checkout-session", verifyJWT, async (req, res) => {
      const paymentInfo = req.body;

      const session = await stripe.checkout.sessions.create({
        line_items: [
          {
            price_data: {
              currency: "usd",
              product_data: {
                name: paymentInfo?.productName,
                description: paymentInfo?.description,
                images: [paymentInfo.image],
              },
              unit_amount: paymentInfo?.price * 100,
            },
            quantity: paymentInfo?.quantity,
          },
        ],
        customer_email: paymentInfo?.email,
        mode: "payment",
        metadata: {
          orderId: paymentInfo?.orderId,
          productId: paymentInfo?.productId,
          customer: paymentInfo?.email,
        },
        success_url: `${process.env.CLIENT_DOMAIN}/payment-success?session_id={CHECKOUT_SESSION_ID}`,
        cancel_url: `${process.env.CLIENT_DOMAIN}/products/${paymentInfo?.productId}`,
      });
      res.send({ url: session.url });
    });

    app.post("/payment-success", async (req, res) => {
      const { sessionId } = req.body;
      const session = await stripe.checkout.sessions.retrieve(sessionId);

      if (session.status === "complete") {
        // Update order payment status
        await ordersCollection.updateOne(
          { _id: new ObjectId(session.metadata.orderId) },
          {
            $set: {
              transactionId: session.payment_intent,
              paymentStatus: "paid",
              paidAt: new Date(),
            },
          }
        );

        // Update product quantity
        const order = await ordersCollection.findOne({
          _id: new ObjectId(session.metadata.orderId),
        });

        await productsCollection.updateOne(
          { _id: new ObjectId(session.metadata.productId) },
          { $inc: { quantity: -order.quantity } }
        );

        return res.send({
          transactionId: session.payment_intent,
          orderId: session.metadata.orderId,
        });
      }
      res.send({ message: "Payment not completed" });
    });

    // ==================== ANALYTICS APIs (Admin) ====================

    app.get("/analytics", verifyJWT, verifyADMIN, async (req, res) => {
      const { period } = req.query; // today, week, month

      let dateFilter = {};
      const now = new Date();

      if (period === "today") {
        dateFilter = {
          createdAt: {
            $gte: new Date(now.setHours(0, 0, 0, 0)),
            $lt: new Date(now.setHours(23, 59, 59, 999)),
          },
        };
      } else if (period === "week") {
        const weekAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
        dateFilter = { createdAt: { $gte: weekAgo } };
      } else if (period === "month") {
        const monthAgo = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
        dateFilter = { createdAt: { $gte: monthAgo } };
      }

      const productsCount = await productsCollection.countDocuments(dateFilter);
      const ordersCount = await ordersCollection.countDocuments(dateFilter);
      const usersCount = await usersCollection.countDocuments(dateFilter);
      const managersCount = await usersCollection.countDocuments({
        role: "manager",
        status: "active",
      });

      res.send({
        products: productsCount,
        orders: ordersCount,
        users: usersCount,
        managers: managersCount,
      });
    });

    // Send a ping to confirm a successful connection
    await client.db("admin").command({ ping: 1 });
    console.log(
      "Pinged your deployment. You successfully connected to MongoDB!"
    );
  } finally {
    // Ensures that the client will close when you finish/error
  }
}
run().catch(console.dir);

app.get("/", (req, res) => {
  res.send("Garments Order & Production Tracker Server is Running...");
});

app.listen(port, () => {
  console.log(`Server is running on port ${port}`);
});

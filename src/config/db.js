import mongoose from 'mongoose';

const dbConnect = async () => {
    try {
        await mongoose.connect(process.env.MONGO_URI, {
            serverSelectionTimeoutMS: 4000,
        });
        console.log('Connected to MongoDB Atlas');
    } catch (error) {
        console.warn("Atlas connection failed (IP not whitelisted or network unreachable):", error.message);
        if (process.env.NODE_ENV === "production") {
            console.error("In-memory fallback is disabled in production.");
            process.exit(1);
        }
        console.log("Starting in-memory MongoDB fallback...");
        try {
            const { MongoMemoryServer } = await import('mongodb-memory-server');
            const mongod = await MongoMemoryServer.create();
            const uri = mongod.getUri();
            await mongoose.connect(uri);
            console.log('Connected to local In-Memory MongoDB');
        } catch (memError) {
            console.error("In-memory MongoDB fallback also failed:", memError.message);
            process.exit(1);
        }
    }
};

export default dbConnect;
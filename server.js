import 'dotenv/config';
import app from "./src/app.js";
import dbConnect from './src/config/db.js';

const PORT = process.env.PORT || 5000;

const startServer = async () => {

    await dbConnect();
    app.listen(PORT, () => {
        console.log(`Server running on port ${PORT}`);
    })

}
startServer();
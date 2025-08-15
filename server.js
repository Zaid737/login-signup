const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const dotenv = require('dotenv');
const mongoose  = require('mongoose');
const User = require('./models/users');

dotenv.config();  //Loads env variables
const app = express();
app.use(express.json());   

mongoose.connect(process.env.MONGODB_URI)
    .then(()=>console.log("MongoDB connected"))
    .catch(err=>console.log(err));


app.post('/signup',async(req,res)=>{
    const{username,password} = req.body;
    try {
        const existingUser = await User.findOne({username});
        if(existingUser)return res.status(400).json({message:'User already exists'});

        const hashedPass = await bcrypt.hash(password,10);

        const newUser = new User({username,password:hashedPass});
        await newUser.save();

        res.json({message:'signup success'});
    } catch (error) {
        res.status(500).json({error:error.message});
    }
});


app.post('/login',async(req,res)=>{
    const { username,password } = req.body;
    try {
        const user = await User.findOne({username});
        if(!user) return res.status(400).json({message:'User not found'});

        const isMatch = await bcrypt.compare(password,user.password);
        if(!isMatch) return res.status(400).json({message:'Invalid credentials'});

        const token = jwt.sign({id:user._id,username:user.username},process.env.JWT_SECRET,{expiresIn:'1h'});
        res.json({message:'Login success',token});
    } catch (error) {
        res.status(501).json({message:'Method does not exist'});
    }
});

const authMiddleware = (req,res,next)=>{
    const token = req.headers.authorization?.split(' ')[1];
    if(!token) return res.status(401).json({message:'Token missing'});
    try {
        const decoded = jwt.verify(token,process.env.JWT_SECRET);
        req.user=decoded;
        next();
    } catch (error) {
        
        res.json({error:error.message});
    }
}

app.get('/profile',authMiddleware,async (req,res)=>{
    try {
        const user = await User.findById(req.user.id).select('-password');

        res.json({message:`Welcome ${user.username}`,user});
    } catch (error) {
     res.status(500).json({ error: error.message });
    }
});

app.listen(process.env.PORT, () => {
    console.log(` Server running on port ${process.env.PORT}`);
});
var express = require("express");
var router = express.Router();
let userController = require('../controllers/users')
let bcrypt = require('bcrypt')
let jwt = require('jsonwebtoken')
let fs = require('fs');
const { CheckLogin } = require("../utils/authHandler");

router.post('/register', async function (req, res, next) {
    try {
        let { username, password, email } = req.body;
        let newUser = await userController.CreateAnUser(
            username, password, email, "69b0ddec842e41e8160132b8"
        )
        res.send(newUser)
    } catch (error) {
        res.status(404).send(error.message)
    }

})
router.post('/login', async function (req, res, next) {
    try {
        let { username, password } = req.body;
        let user = await userController.GetAnUserByUsername(username);
        if (!user) {
            res.status(404).send({
                message: "thong tin dang nhap sai"
            })
            return;
        }
        if (user.lockTime > Date.now()) {
            res.status(404).send({
                message: "ban dang bi ban"
            })
            return
        }
        if (bcrypt.compareSync(password, user.password)) {
            loginCount = 0;
            await user.save()
            let token = jwt.sign({
                id: user._id
            }, 'secret', {
                expiresIn: '1h'
            })
            res.send(token)
        } else {
            user.loginCount++;
            if (user.loginCount == 3) {
                user.loginCount = 0;
                user.lockTime = Date.now() + 3600 * 1000
            }
            await user.save()
            res.status(404).send({
                message: "thong tin dang nhap sai"
            })
        }
    } catch (error) {
        res.status(404).send({
            message: error.message
        })
    }

})
router.get('/me',CheckLogin,function(req,res,next){
    res.send(req.user)
})

router.post('/change-password', CheckLogin, async function (req, res) {
    try {
        let { oldPassword, newPassword } = req.body;

        let user = req.user;

        // 1. check old password
        if (!bcrypt.compareSync(oldPassword, user.password)) {
            return res.status(400).send({
                message: "Old password is incorrect"
            });
        }

        // 2. validate new password
        if (newPassword.length < 8) {
            return res.status(400).send({
                message: "Password must be at least 8 characters"
            });
        }

        if (!/[A-Z]/.test(newPassword)) {
            return res.status(400).send({
                message: "Must contain uppercase letter"
            });
        }

        if (!/[0-9]/.test(newPassword)) {
            return res.status(400).send({
                message: "Must contain number"
            });
        }

        if (!/[!@#$%^&*]/.test(newPassword)) {
            return res.status(400).send({
                message: "Must contain special character"
            });
        }

        // 3. update password
        user.password = newPassword;
        await user.save();

        res.send({
            message: "Password changed successfully"
        });

    } catch (error) {
        res.status(500).send({
            message: error.message
        });
    }
});

module.exports = router;
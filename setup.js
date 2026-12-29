const b=require('crypto').randomBytes(32);console.log('ADMIN_TOTP_SECRET='+[...b].map(x=>'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[x&31]).join(''));

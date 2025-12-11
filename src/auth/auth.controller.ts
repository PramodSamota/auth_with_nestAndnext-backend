import { Controller, Post, Body, Req, Res } from '@nestjs/common';
import { AuthService } from './auth.service';
import { UsersService } from '../users/users.service';
import type { Request, Response } from 'express';

@Controller('api/auth')
export class AuthController {
  constructor(
    private authService: AuthService,
    private usersService: UsersService,
  ) {}

  @Post('signup')
  async signup(
    @Body() body: { name: string; email: string; password: string },
  ) {
    const { name, email, password } = body;
    return this.authService.signup(name, email, password);
  }

  @Post('login')
  async login(
    @Body() body: { email: string; password: string },
    @Res({ passthrough: true }) res: Response,
  ) {
    const { email, password } = body;

    const accessSecret = process.env.ACCESS_TOKEN_SECRET;
    const refreshSecret = process.env.REFRESH_TOKEN_SECRET;
    if (!accessSecret || !refreshSecret) {
      throw new Error('Missing ACCESS_TOKEN_SECRET or REFRESH_TOKEN_SECRET');
    }
    const cfg = {
      accessSecret,
      refreshSecret,
      accessExpSec: parseDuration(process.env.ACCESS_TOKEN_EXP || '15m'),
      refreshExpSec: parseDuration(process.env.REFRESH_TOKEN_EXP || '7d'),
    };

    const { accessToken, refreshToken, user } = await this.authService.login(
      email,
      password,
      cfg,
    );

    res.cookie('access_token', accessToken, {
      httpOnly: true,
      secure: process.env.COOKIE_SECURE === 'true',
      sameSite: 'lax',
      maxAge: cfg.accessExpSec * 1000,
      domain: process.env.COOKIE_DOMAIN || undefined,
    });

    res.cookie('refresh_token', refreshToken, {
      httpOnly: true,
      secure: process.env.COOKIE_SECURE === 'true',
      sameSite: 'lax',
      maxAge: cfg.refreshExpSec * 1000,
      domain: process.env.COOKIE_DOMAIN || undefined,
    });

    return { user };
  }

  @Post('refresh')
  async refresh(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const incoming = (req.cookies as Record<string, string>)['refresh_token'];

    const accessSecret = process.env.ACCESS_TOKEN_SECRET;
    const refreshSecret = process.env.REFRESH_TOKEN_SECRET;
    if (!accessSecret || !refreshSecret) {
      throw new Error('Missing ACCESS_TOKEN_SECRET or REFRESH_TOKEN_SECRET');
    }
    const cfg = {
      accessSecret,
      refreshSecret,
      accessExpSec: parseDuration(process.env.ACCESS_TOKEN_EXP || '15m'),
      refreshExpSec: parseDuration(process.env.REFRESH_TOKEN_EXP || '7d'),
    };

    const { accessToken, refreshToken } = await this.authService.refresh(
      incoming,
      cfg,
    );

    // Set rotated tokens
    res.cookie('access_token', accessToken, {
      httpOnly: true,
      secure: process.env.COOKIE_SECURE === 'true',
      sameSite: 'lax',
      maxAge: cfg.accessExpSec * 1000,
    });

    res.cookie('refresh_token', refreshToken, {
      httpOnly: true,
      secure: process.env.COOKIE_SECURE === 'true',
      sameSite: 'lax',
      maxAge: cfg.refreshExpSec * 1000,
    });

    return { ok: true };
  }

  @Post('logout')
  logout(@Res({ passthrough: true }) res: Response) {
    res.clearCookie('access_token');
    res.clearCookie('refresh_token');
    return { ok: true };
  }
}

function parseDuration(str: string) {
  if (/^\d+$/.test(str)) return parseInt(str, 10);
  if (str.endsWith('m')) return parseInt(str) * 60;
  if (str.endsWith('h')) return parseInt(str) * 3600;
  if (str.endsWith('d')) return parseInt(str) * 86400;
  return 900;
}

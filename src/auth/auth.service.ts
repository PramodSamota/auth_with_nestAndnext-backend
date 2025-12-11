import { Injectable, UnauthorizedException } from '@nestjs/common';
import { UsersService } from '../users/users.service';
import {
  createToken,
  verifyToken,
  genRandomString,
  sign,
} from '../common/util';
import { User } from '../users/user.entity/user.entity';
import { DataSource } from 'typeorm';

@Injectable()
export class AuthService {
  constructor(
    private usersService: UsersService,
    private dataSource: DataSource,
  ) {}

  async signup(name: string, email: string, password: string) {
    const exists = await this.usersService.findByEmail(email);
    if (exists) throw new Error('Email already registered');

    const user = await this.usersService.createUser(name, email, password);
    return { id: user.id, name: user.name, email: user.email };
  }

  async login(
    email: string,
    password: string,
    cfg: {
      accessSecret: string;
      refreshSecret: string;
      accessExpSec: number;
      refreshExpSec: number;
    },
  ) {
    const user = await this.usersService.validateUser(email, password);
    if (!user) throw new UnauthorizedException('Invalid email or password');

    const now = Date.now();

    // Access token (short-lived)
    const accessPayload = {
      sub: user.id,
      type: 'access',
      exp: now + cfg.accessExpSec * 1000,
    };
    const accessToken = createToken(accessPayload, cfg.accessSecret);

    // Refresh token (long random value)
    const refreshPlain = genRandomString(64);
    const refreshPayload = {
      sub: user.id,
      type: 'refresh',
      token: refreshPlain,
      exp: now + cfg.refreshExpSec * 1000,
    };
    const refreshToken = createToken(refreshPayload, cfg.refreshSecret);

    // Store hashed version of refresh token
    const hashed = sign(refreshPlain, cfg.refreshSecret);
    await this.usersService.setCurrentRefreshToken(user.id, hashed);

    return {
      accessToken,
      refreshToken,
      user: { id: user.id, email: user.email, name: user.name },
    };
  }

  async refresh(
    incomingRefreshToken: string,
    cfg: {
      accessSecret: string;
      refreshSecret: string;
      accessExpSec: number;
      refreshExpSec: number;
    },
  ) {
    const payload = verifyToken(incomingRefreshToken, cfg.refreshSecret) as {
      sub: number;
      type: string;
      token?: string;
      exp: number;
    } | null;

    if (!payload || payload.type !== 'refresh')
      throw new UnauthorizedException('Invalid refresh token');

    if (payload.exp < Date.now())
      throw new UnauthorizedException('Refresh token expired');

    const repo = this.dataSource.getRepository(User);
    const dbUser = await repo.findOneBy({ id: String(payload.sub) });

    if (!dbUser) throw new UnauthorizedException('User not found');

    // Compare hashed version
    if (!payload.token) {
      throw new UnauthorizedException('Malformed refresh token payload');
    }
    const expected = sign(payload.token, cfg.refreshSecret);

    if (expected !== dbUser.currentHashedRefreshToken) {
      await this.usersService.setCurrentRefreshToken(dbUser.id, '');
      throw new UnauthorizedException('Refresh token revoked');
    }

    // ROTATE Refresh Token
    const newPlain = genRandomString(64);
    const now = Date.now();

    const newRefreshPayload = {
      sub: dbUser.id,
      token: newPlain,
      type: 'refresh',
      exp: now + cfg.refreshExpSec * 1000,
    };
    const newRefreshToken = createToken(newRefreshPayload, cfg.refreshSecret);

    const newHashed = sign(newPlain, cfg.refreshSecret);
    await this.usersService.setCurrentRefreshToken(dbUser.id, newHashed);

    // New Access Token
    const newAccessPayload = {
      sub: dbUser.id,
      type: 'access',
      exp: now + cfg.accessExpSec * 1000,
    };
    const newAccessToken = createToken(newAccessPayload, cfg.accessSecret);

    return {
      accessToken: newAccessToken,
      refreshToken: newRefreshToken,
    };
  }
}

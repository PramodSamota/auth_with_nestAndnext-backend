import { Injectable, UnauthorizedException } from '@nestjs/common';
import { DataSource } from 'typeorm';
import { User } from './user.entity/user.entity';
import { hashPassword, verifyPassword, verifyToken } from '../common/util';

@Injectable()
export class UsersService {
  constructor(private dataSource: DataSource) {}

  async createUser(name: string, email: string, password: string) {
    const { salt, hash } = hashPassword(password);
    const repo = this.dataSource.getRepository(User);
    const user = repo.create({
      name,
      email,
      passwordHash: hash,
      passwordSalt: salt,
    });
    return repo.save(user);
  }

  async findByEmail(email: string) {
    const repo = this.dataSource.getRepository(User);
    return repo.findOneBy({ email });
  }

  async findById(id: string) {
    const repo = this.dataSource.getRepository(User);
    return repo.findOneBy({ id });
  }

  async validateUser(email: string, password: string) {
    const user = await this.findByEmail(email);
    if (!user) return null;
    const ok = verifyPassword(password, user.passwordSalt, user.passwordHash);
    return ok ? user : null;
  }

  async setCurrentRefreshToken(userId: string, hashedToken: string) {
    const repo = this.dataSource.getRepository(User);
    await repo.update(
      { id: userId },
      { currentHashedRefreshToken: hashedToken },
    );
  }

  async getCurrentUser(accessToken: string) {
    const accessSecret = process.env.ACCESS_TOKEN_SECRET;
    if (!accessSecret) throw new Error('ACCESS_TOKEN_SECRET missing');

    let raw: unknown;
    try {
      raw = verifyToken(accessToken, accessSecret);
    } catch {
      throw new UnauthorizedException('Invalid access token');
    }

    function isTokenPayload(
      obj: unknown,
    ): obj is { sub: string; type: 'access' | 'refresh'; exp: number } {
      if (typeof obj !== 'object' || obj === null) return false;
      const o = obj as Record<string, unknown>;
      return (
        typeof o.sub === 'string' &&
        (o.type === 'access' || o.type === 'refresh') &&
        typeof o.exp === 'number'
      );
    }

    if (!isTokenPayload(raw) || raw.type !== 'access') {
      throw new UnauthorizedException('Invalid access token');
    }

    const payload = raw;

    // exp is typically in seconds (JWT), compare to current time in seconds
    if (payload.exp < Math.floor(Date.now() / 1000)) {
      throw new UnauthorizedException('Access token expired');
    }

    const user = await this.findById(payload.sub);
    if (!user) throw new UnauthorizedException('User not found');

    return {
      id: user.id,
      name: user.name,
      email: user.email,
    };
  }

  async getAllUsers() {
    const repo = this.dataSource.getRepository(User);
    return repo.find();
  }
}

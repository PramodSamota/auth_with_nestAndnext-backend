import { Injectable } from '@nestjs/common';
import { DataSource } from 'typeorm';
import { User } from './user.entity/user.entity';
import { hashPassword, verifyPassword } from '../common/util';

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

  async removeRefreshToken(userId: string) {
    const repo = this.dataSource.getRepository(User);
    await repo.update({ id: userId }, { currentHashedRefreshToken: null });
  }
}

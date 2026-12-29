import { expect, test } from '@playwright/test';
import { env } from '../../lib/env';

// Landing-page "Latest announcements" section coverage. Runs in the
// `public-ui` project: no storageState, no login. The section is fed from
// `<BUNYIP_BLOG_URL>/feed.xml` by `bunyip-web/src/announcements.rs` and
// cached ~15 minutes, so this spec pins STRUCTURE (section id, headings,
// link shapes, card count cap) and never post titles or dates.
//
// Skipped on production: the landing content varies by deployment and the
// feed cache cadence makes title/date assertions flaky; staging is the
// supported environment for this coverage.
test.describe('landing announcements', () => {
  test.skip(env.isProduction, 'landing content varies on production');

  test('section exposes Latest announcements with its two blog links', async ({ page }) => {
    await page.goto(env.baseURL + '/');

    const section = page.locator('section#announcements');
    await expect(section).toBeVisible();

    const heading = section.getByRole('heading', { level: 2, name: 'Latest announcements' });
    await expect(heading).toBeVisible();

    // The header "Visit the blog" link renders whenever the section renders.
    const visitBlog = section.getByRole('link', { name: /Visit the blog/ });
    await expect(visitBlog).toBeVisible();
    const visitHref = await visitBlog.getAttribute('href');
    expect(visitHref, 'Visit the blog href').toMatch(/^https:\/\//);

    // Section must sit before the newsletter block so visitors read
    // announcements first.
    const announcementsBox = await section.boundingBox();
    const newsletterBox = await page.locator('#newsletter').boundingBox();
    expect(announcementsBox).not.toBeNull();
    expect(newsletterBox).not.toBeNull();
    if (announcementsBox && newsletterBox) {
      expect(announcementsBox.y).toBeLessThan(newsletterBox.y);
    }

    // Cards and the fallback line are mutually exclusive: the markup
    // renders one or the other based on the cached feed state.
    const cards = section.locator('ul > li');
    const cardCount = await cards.count();
    expect(cardCount).toBeLessThanOrEqual(3);

    if (cardCount > 0) {
      const blogHost = new URL(visitHref!).host;
      for (let i = 0; i < cardCount; i++) {
        const card = cards.nth(i);
        const cardLink = card.locator('h3 a').first();
        await expect(cardLink).toBeVisible();
        const cardHref = await cardLink.getAttribute('href');
        expect(cardHref, `card ${i} href`).not.toBeNull();
        expect(new URL(cardHref!).host, `card ${i} host`).toBe(blogHost);

        const time = card.locator('time[datetime]').first();
        await expect(time).toBeVisible();
        const datetime = await time.getAttribute('datetime');
        expect(datetime, `card ${i} datetime`).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      }

      const allAnnouncements = section.getByRole('link', { name: /All announcements/ });
      await expect(allAnnouncements).toBeVisible();
      const allHref = await allAnnouncements.getAttribute('href');
      expect(allHref, 'All announcements href').toBe(`${visitHref!.replace(/\/$/, '')}/blog/tag/announcement`);
    } else {
      // Zero cards: the fallback line fills the slot.
      await expect(section.getByText('News and updates are on the blog.')).toBeVisible();
      await expect(section.getByRole('link', { name: /All announcements/ })).toHaveCount(0);
    }
  });
});
